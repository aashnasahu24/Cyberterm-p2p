package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
)

const (
	MagicByte   byte   = 0x43 // 'C' for CyberTerm
	HeaderSize  int    = 5    // 1 byte Magic + 4 bytes Length
	DefaultAddr string = "127.0.0.1:9090"
)

// Packet represents framed application data
type Packet struct {
	Payload []byte
}

// Encode converts a payload into framed binary data
func Encode(payload []byte) []byte {
	length := uint32(len(payload))
	buf := make([]byte, HeaderSize+int(length))

	buf[0] = MagicByte
	binary.BigEndian.PutUint32(buf[1:5], length)
	copy(buf[5:], payload)

	return buf
}

// ReadPacket parses incoming framed data from a socket reader
func ReadPacket(r io.Reader) (*Packet, error) {
	header := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}

	if header[0] != MagicByte {
		return nil, fmt.Errorf("invalid protocol magic byte: 0x%x", header[0])
	}

	payloadLen := binary.BigEndian.Uint32(header[1:5])
	payload := make([]byte, payloadLen)

	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("failed to read full payload: %w", err)
	}

	return &Packet{Payload: payload}, nil
}

// StartServer runs the P2P listener
func StartServer(addr string) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Printf("[!] Listener Error: %v\n", err)
		return
	}
	defer listener.Close()

	fmt.Printf("[*] Node listening on tcp://%s\n", addr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("[!] Accept Error: %v\n", err)
			continue
		}

		go handleConnection(conn)
	}
}

func handleConnection(conn net.Conn) {
	defer conn.Close()
	remoteAddr := conn.RemoteAddr().String()
	fmt.Printf("[+] Peer connected from: %s\n", remoteAddr)

	for {
		packet, err := ReadPacket(conn)
		if err != nil {
			if err == io.EOF {
				fmt.Printf("[-] Peer %s disconnected.\n", remoteAddr)
			} else {
				fmt.Printf("[!] Error reading packet from %s: %v\n", remoteAddr, err)
			}
			return
		}

		fmt.Printf("[%s] RAW FRAME RECV: %s\n", remoteAddr, string(packet.Payload))
	}
}

// SendMessage connects to a target peer and streams a framed payload
func SendMessage(targetAddr string, message string) {
	conn, err := net.Dial("tcp", targetAddr)
	if err != nil {
		fmt.Printf("[!] Connection failed to %s: %v\n", targetAddr, err)
		return
	}
	defer conn.Close()

	frame := Encode([]byte(message))
	_, err = conn.Write(frame)
	if err != nil {
		fmt.Printf("[!] Transmission error: %v\n", err)
		return
	}

	fmt.Printf("[>] Sent framed message (%d bytes total) to %s\n", len(frame), targetAddr)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage:")
		fmt.Println("  Run Server: go run main.go server <port>")
		fmt.Println("  Send Msg:   go run main.go client <target_ip:port> <message>")
		return
	}

	mode := os.Args[1]

	switch mode {
	case "server":
		port := "9090"
		if len(os.Args) >= 3 {
			port = os.Args[2]
		}
		StartServer("0.0.0.0:" + port)

	case "client":
		if len(os.Args) < 4 {
			fmt.Println("[!] Target address and message required for client mode.")
			return
		}
		target := os.Args[2]
		msg := os.Args[3]
		SendMessage(target, msg)

	default:
		fmt.Println("[!] Unknown mode. Use 'server' or 'client'.")
	}
}