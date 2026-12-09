// This is a fixture for the benchmarks of many SSH sessions: an SSH
// server in one process, which costs a goroutine for each session, so
// that thousands of sessions measure the client and not the server.
// OpenSSH forks a process for each session and each command, and is the
// fixture for what one session costs.
//
// It takes one public key, and answers these commands without a shell:
//
//	true, false          exit with 0 or 1
//	echo WORDS           write WORDS and a newline
//	echo-err WORDS       write WORDS to standard error, and exit with 3
//	sleep SECONDS        exit with 0 after that time, or end if the
//	                     channel closes first
//	kill                 end with the signal KILL
//	head -c N /dev/zero  write N zero bytes
//	cat                  write back the input until its end
//
// Any other command is written back after "ran: ". A direct-tcpip or a
// direct-streamlocal channel, which a forward opens, writes back what
// it reads. A global request is answered with a failure, which is all
// that a keepalive asks for.
//
//	lightsshd LISTEN AUTHORIZED-KEY-FILE HOST-KEY-OUT
//
// It writes its host key, in the format of authorized_keys, to
// HOST-KEY-OUT.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: lightsshd LISTEN AUTHORIZED-KEY-FILE HOST-KEY-OUT")
	}
	text, err := os.ReadFile(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	allowed, _, _, _, err := ssh.ParseAuthorizedKey(text)
	if err != nil {
		log.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[3], ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644); err != nil {
		log.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), allowed.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go serve(conn, config)
	}
}

func serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, globals, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go func() {
		for request := range globals {
			if request.WantReply {
				request.Reply(false, nil)
			}
		}
	}()
	for offered := range channels {
		switch offered.ChannelType() {
		case "session":
			channel, requests, err := offered.Accept()
			if err != nil {
				return
			}
			go session(channel, requests)
		case "direct-tcpip", "direct-streamlocal@openssh.com":
			channel, requests, err := offered.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(requests)
			go func() {
				io.Copy(channel, channel)
				channel.CloseWrite()
				channel.Close()
			}()
		default:
			offered.Reject(ssh.UnknownChannelType, "not this kind")
		}
	}
}

func exit(channel ssh.Channel, status uint32) {
	channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
}

func session(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for request := range requests {
		if request.Type != "exec" {
			if request.WantReply {
				request.Reply(false, nil)
			}
			continue
		}
		var exec struct{ Command string }
		ssh.Unmarshal(request.Payload, &exec)
		request.Reply(true, nil)
		// The rest of the requests, of which there should be none, are
		// refused while the command runs.
		closed := make(chan struct{})
		go func() {
			for r := range requests {
				if r.WantReply {
					r.Reply(false, nil)
				}
			}
			close(closed)
		}()
		run(channel, exec.Command, closed)
		return
	}
}

func run(channel ssh.Channel, command string, closed <-chan struct{}) {
	name, rest, _ := strings.Cut(command, " ")
	switch name {
	case "true":
		exit(channel, 0)
	case "false":
		exit(channel, 1)
	case "echo":
		fmt.Fprintln(channel, rest)
		exit(channel, 0)
	case "echo-err":
		fmt.Fprintln(channel.Stderr(), rest)
		exit(channel, 3)
	case "sleep":
		seconds, _ := strconv.ParseFloat(rest, 64)
		select {
		case <-time.After(time.Duration(seconds * float64(time.Second))):
			exit(channel, 0)
		case <-closed:
		}
	case "kill":
		payload := []byte{}
		payload = appendString(payload, "KILL")
		payload = append(payload, 0)
		payload = appendString(payload, "")
		payload = appendString(payload, "")
		channel.SendRequest("exit-signal", false, payload)
	case "head":
		var n int64
		fmt.Sscanf(rest, "-c %d /dev/zero", &n)
		io.CopyN(channel, zeros{}, n)
		exit(channel, 0)
	case "cat":
		io.Copy(channel, channel)
		exit(channel, 0)
	default:
		fmt.Fprintf(channel, "ran: %s\n", command)
		exit(channel, 0)
	}
	channel.CloseWrite()
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
