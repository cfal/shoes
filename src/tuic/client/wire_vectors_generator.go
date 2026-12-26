// Runs as vectors_test.go in a copy of sing-quic 75c3ac4fa12b/tuic.
package tuic

import (
	"fmt"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"testing"
)

func TestVectors(t *testing.T) {
	for _, s := range []string{"example.com:853", "192.0.2.53:853", "[2001:db8::53]:853"} {
		m := udpMessage{sessionID: 258, packetID: 772, fragmentTotal: 1, destination: M.ParseSocksaddr(s), data: buf.As([]byte("abc"))}
		fmt.Printf("%s %x\n", s, m.pack().Bytes())
		payload := make([]byte, 2367)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		m.data = buf.As(payload)
		for _, part := range fragUDPMessage(&m, 1200) {
			fmt.Printf("%x\n", part.pack().Bytes())
		}
	}
}
