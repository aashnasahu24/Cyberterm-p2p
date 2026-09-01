package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	MagicByte   byte = 0x43 // 'C' for CyberTerm
	HeaderSize  int  = 5
	MaxFrameLen int  = 1 << 20 // 1 MiB cap — prevents a hostile/garbled peer from claiming a huge length and OOMing us
)

// Styling definitions (Cyber aesthetic)
var (
	greenStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FF66")).Bold(true)
	cyanStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FFFF"))
	redStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF0055"))
	dimStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#555555"))
	boxStyle   = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#00FF66")).
			Padding(1, 2)
)

// -----------------------------------------------------------------------------
// Core Crypto & Framing Logic
// -----------------------------------------------------------------------------

func EncodeFrame(payload []byte) []byte {
	length := uint32(len(payload))
	buf := make([]byte, HeaderSize+int(length))
	buf[0] = MagicByte
	binary.BigEndian.PutUint32(buf[1:5], length)
	copy(buf[5:], payload)
	return buf
}

func ReadFrame(r io.Reader) ([]byte, error) {
	header := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	if header[0] != MagicByte {
		return nil, fmt.Errorf("invalid protocol magic byte")
	}
	payloadLen := binary.BigEndian.Uint32(header[1:5])
	if payloadLen > uint32(MaxFrameLen) {
		return nil, fmt.Errorf("frame too large: %d bytes (max %d)", payloadLen, MaxFrameLen)
	}
	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// PerformECDHHandshake gives you CONFIDENTIALITY (an eavesdropper can't read traffic)
// but NOT AUTHENTICATION — nothing here proves the remote peer is who you think it is,
// so a man-in-the-middle can still transparently proxy + decrypt the session. Worth
// calling out explicitly in your writeup, or extend it with a fingerprint/passphrase
// verification step (e.g. print SHA256(sessionKey) on both sides, compare out-of-band).
func PerformECDHHandshake(conn net.Conn, isInitiator bool) ([]byte, error) {
	var localPriv, localPub [32]byte
	if _, err := rand.Read(localPriv[:]); err != nil {
		return nil, err
	}
	curve25519.ScalarBaseMult(&localPub, &localPriv)

	var remotePub [32]byte
	if isInitiator {
		if _, err := conn.Write(EncodeFrame(localPub[:])); err != nil {
			return nil, err
		}
		rawRemotePub, err := ReadFrame(conn)
		if err != nil {
			return nil, err
		}
		copy(remotePub[:], rawRemotePub)
	} else {
		rawRemotePub, err := ReadFrame(conn)
		if err != nil {
			return nil, err
		}
		copy(remotePub[:], rawRemotePub)
		if _, err := conn.Write(EncodeFrame(localPub[:])); err != nil {
			return nil, err
		}
	}

	sharedSecret, err := curve25519.X25519(localPriv[:], remotePub[:])
	if err != nil {
		return nil, err
	}

	hkdfReader := hkdf.New(sha256.New, sharedSecret, nil, []byte("CYBERTERM_P2P_V1"))
	sessionKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, sessionKey); err != nil {
		return nil, err
	}

	return sessionKey, nil
}

func EncryptPayload(key []byte, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aesGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return aesGCM.Seal(nonce, nonce, plaintext, nil), nil
}

func DecryptPayload(key []byte, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := aesGCM.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("payload short")
	}
	return aesGCM.Open(nil, ciphertext[:nonceSize], ciphertext[nonceSize:], nil)
}

// -----------------------------------------------------------------------------
// TUI Messages & State Management
//
// IMPORTANT ARCHITECTURE NOTE: Bubble Tea owns exactly one `model` value and
// only ever mutates it inside Update(). Goroutines (network I/O) must NEVER
// touch model fields directly — they only send Msg values down subChan.
// Update() is the single place state changes happen, so no mutex is needed.
// -----------------------------------------------------------------------------

type IncomingMsg struct {
	Sender  string
	Content string
}

type SysLogMsg string

// ConnectedMsg reports a freshly-established (outbound or inbound) session.
// Only Update() applies this to the model — the handshake goroutines that
// produce it never touch model state themselves.
type ConnectedMsg struct {
	Conn net.Conn
	Key  []byte
	Addr string
}

// DisconnectedMsg reports that a specific connection has closed, so Update()
// can clear state only if that connection is still the active one (avoids a
// stale readLoop from an old connection clobbering a newer session).
type DisconnectedMsg struct {
	Conn net.Conn
	Addr string
}

type model struct {
	listenPort string
	activeConn net.Conn
	sessionKey []byte
	peerAddr   string
	messages   []string
	inputText  string
	subChan    chan tea.Msg
	quitting   bool
}

func initialModel(port string) model {
	return model{
		listenPort: port,
		messages:   []string{"[SYSTEM] Node initialized. Use /connect <IP:Port> or await inbound peer."},
		subChan:    make(chan tea.Msg),
	}
}

func (m model) Init() tea.Cmd {
	return tea.Batch(
		tea.EnterAltScreen,
		listenForEvents(m.subChan),
	)
}

func listenForEvents(subChan chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		return <-subChan
	}
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.Type {
		case tea.KeyCtrlC, tea.KeyEsc:
			m.quitting = true
			if m.activeConn != nil {
				m.activeConn.Close()
			}
			return m, tea.Quit

		case tea.KeyBackspace:
			if len(m.inputText) > 0 {
				m.inputText = m.inputText[:len(m.inputText)-1]
			}

		case tea.KeyEnter:
			if len(m.inputText) == 0 {
				return m, nil
			}
			cmdText := m.inputText
			m.inputText = ""

			if strings.HasPrefix(cmdText, "/connect ") {
				target := strings.TrimPrefix(cmdText, "/connect ")
				if m.activeConn != nil {
					m.messages = append(m.messages, redStyle.Render("[SYSTEM] Already connected — /quit and restart to switch peers."))
					return m, listenForEvents(m.subChan)
				}
				go dialPeer(target, m.subChan)
				m.messages = append(m.messages, dimStyle.Render(fmt.Sprintf("[SYSTEM] Dialing peer %s...", target)))
			} else if cmdText == "/quit" {
				m.quitting = true
				if m.activeConn != nil {
					m.activeConn.Close()
				}
				return m, tea.Quit
			} else if m.activeConn != nil && len(m.sessionKey) > 0 {
				go sendEncrypted(m.activeConn, m.sessionKey, cmdText, m.subChan)
			} else {
				m.messages = append(m.messages, redStyle.Render("[SYSTEM] No active encrypted peer connection!"))
			}

		case tea.KeyRunes:
			m.inputText += string(msg.Runes)
		}

	case ConnectedMsg:
		if m.activeConn != nil {
			// Single-peer policy: already connected, reject the new one.
			msg.Conn.Close()
			m.messages = append(m.messages, redStyle.Render(fmt.Sprintf("[SYSTEM] Rejected extra connection from %s (already connected).", msg.Addr)))
			return m, listenForEvents(m.subChan)
		}
		m.activeConn = msg.Conn
		m.sessionKey = msg.Key
		m.peerAddr = msg.Addr
		m.messages = append(m.messages, greenStyle.Render(fmt.Sprintf("[🔒] Secure session established with %s! Key: %x...", msg.Addr, msg.Key[:6])))
		go readLoop(msg.Conn, msg.Key, msg.Addr, m.subChan)
		return m, listenForEvents(m.subChan)

	case DisconnectedMsg:
		if m.activeConn == msg.Conn {
			m.activeConn = nil
			m.sessionKey = nil
			m.peerAddr = ""
		}
		m.messages = append(m.messages, redStyle.Render(fmt.Sprintf("[SYSTEM] Connection to %s closed.", msg.Addr)))
		return m, listenForEvents(m.subChan)

	case IncomingMsg:
		line := fmt.Sprintf("%s %s", cyanStyle.Render("["+msg.Sender+"]:"), msg.Content)
		m.messages = append(m.messages, line)
		return m, listenForEvents(m.subChan)

	case SysLogMsg:
		m.messages = append(m.messages, greenStyle.Render(string(msg)))
		return m, listenForEvents(m.subChan)
	}

	return m, nil
}

func (m model) View() string {
	if m.quitting {
		return ""
	}
	var s strings.Builder

	s.WriteString(greenStyle.Render("⚡ CYBERTERM P2P ENCRYPTED NODE ⚡") + "\n")
	status := redStyle.Render("DISCONNECTED")
	if m.activeConn != nil {
		status = greenStyle.Render("SECURE TUNNEL ACTIVE -> " + m.peerAddr)
	}
	s.WriteString(fmt.Sprintf("%s | Listening on Port: %s\n\n", status, m.listenPort))

	msgBox := strings.Join(m.messages, "\n")
	s.WriteString(boxStyle.Width(72).Height(12).Render(msgBox) + "\n\n")

	s.WriteString(greenStyle.Render("> ") + m.inputText + dimStyle.Render("█") + "\n")
	s.WriteString(dimStyle.Render("Commands: /connect <IP:Port> | /quit | Press Ctrl+C to exit"))

	return s.String()
}

// -----------------------------------------------------------------------------
// Async Network Handlers — these ONLY send Msg values on subChan.
// They never read or write model fields. This is what fixes the original
// bug, where goroutines mutated a `model` copy the running Program never saw.
// -----------------------------------------------------------------------------

func dialPeer(target string, subChan chan tea.Msg) {
	conn, err := net.Dial("tcp", target)
	if err != nil {
		subChan <- SysLogMsg(fmt.Sprintf("[ERROR] Connection failed: %v", err))
		return
	}

	sessionKey, err := PerformECDHHandshake(conn, true)
	if err != nil {
		subChan <- SysLogMsg(fmt.Sprintf("[ERROR] Handshake failed: %v", err))
		conn.Close()
		return
	}

	subChan <- ConnectedMsg{Conn: conn, Key: sessionKey, Addr: target}
}

func sendEncrypted(conn net.Conn, key []byte, msg string, subChan chan tea.Msg) {
	encrypted, err := EncryptPayload(key, []byte(msg))
	if err != nil {
		subChan <- SysLogMsg(fmt.Sprintf("[ERROR] Encrypt error: %v", err))
		return
	}

	if _, err := conn.Write(EncodeFrame(encrypted)); err != nil {
		subChan <- SysLogMsg(fmt.Sprintf("[ERROR] Transmission failed: %v", err))
		return
	}

	subChan <- IncomingMsg{Sender: "YOU", Content: msg}
}

func readLoop(conn net.Conn, key []byte, addr string, subChan chan tea.Msg) {
	defer func() {
		conn.Close()
		subChan <- DisconnectedMsg{Conn: conn, Addr: addr}
	}()

	for {
		frame, err := ReadFrame(conn)
		if err != nil {
			return
		}
		plaintext, err := DecryptPayload(key, frame)
		if err != nil {
			subChan <- SysLogMsg("[ERROR] Invalid MAC/Decryption failure!")
			return
		}

		subChan <- IncomingMsg{Sender: addr, Content: string(plaintext)}
	}
}

// startServerListener runs for the whole process lifetime, accepting inbound
// peers and handshaking them. It only ever talks to the model via subChan.
func startServerListener(port string, subChan chan tea.Msg) {
	listener, err := net.Listen("tcp", "0.0.0.0:"+port)
	if err != nil {
		subChan <- SysLogMsg(fmt.Sprintf("[ERROR] Server listener failed: %v", err))
		return
	}
	defer listener.Close()

	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}

		remoteAddr := conn.RemoteAddr().String()
		subChan <- SysLogMsg(fmt.Sprintf("[+] Inbound peer connection from %s", remoteAddr))

		go func(conn net.Conn, remoteAddr string) {
			sessionKey, err := PerformECDHHandshake(conn, false)
			if err != nil {
				subChan <- SysLogMsg(fmt.Sprintf("[ERROR] Inbound handshake failed: %v", err))
				conn.Close()
				return
			}
			subChan <- ConnectedMsg{Conn: conn, Key: sessionKey, Addr: remoteAddr}
		}(conn, remoteAddr)
	}
}

func main() {
	port := "9090"
	if len(os.Args) >= 2 {
		port = os.Args[1]
	}

	m := initialModel(port)
	go startServerListener(port, m.subChan)

	p := tea.NewProgram(m)
	if _, err := p.Run(); err != nil {
		fmt.Printf("Fatal TUI Error: %v\n", err)
		os.Exit(1)
	}
}
