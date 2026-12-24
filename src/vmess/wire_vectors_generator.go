// Runs with go run in a module using sing-box 0af5fae7c47d09682e4e53a077a58d9d463f524f dependencies.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"golang.org/x/crypto/sha3"
	"hash/fnv"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

const userID = "00112233-4455-4677-8899-aabbccddeeff"
const timestamp = int64(1700000000)

func sequence(start byte, length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func seal(key, nonce, plaintext, additional []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead.Seal(nil, nonce, plaintext, additional)
}

type vmessCase struct {
	name         string
	seed         int
	security     byte
	securityName string
	command      byte
	commandName  string
	masking      bool
	padding      bool
	destination  M.Socksaddr
	rawAddress   []byte
}

func makeVMess(c vmessCase) (header, body []byte) {
	user := uuid.FromStringOrNil(userID)
	key := vmess.Key(user)
	requestIV := sequence(0x10, 16)
	requestKey := sequence(0x20, 16)
	option := byte(vmess.RequestOptionChunkStream)
	if c.masking {
		option |= vmess.RequestOptionChunkMasking
	}
	if c.padding {
		option |= vmess.RequestOptionGlobalPadding
	}

	plain := buf.New()
	plain.WriteByte(vmess.Version)
	plain.Write(requestIV)
	plain.Write(requestKey)
	plain.WriteByte(0x5a)
	plain.WriteByte(option)
	plain.WriteByte(3<<4 | c.security)
	plain.WriteByte(0)
	plain.WriteByte(c.command)
	if c.rawAddress != nil {
		plain.Write(c.rawAddress)
	} else if err := vmess.AddressSerializer.WriteAddrPort(plain, c.destination); err != nil {
		panic(err)
	}
	plain.Write([]byte{0xa0, 0xa1, 0xa2})
	hash := fnv.New32a()
	hash.Write(plain.Bytes())
	plain.Write(hash.Sum(nil))

	rand.Reader = bytes.NewReader(bytes.Repeat([]byte{byte(c.seed + 1)}, 16))
	auth := buf.New()
	vmess.AuthID(key, time.Unix(timestamp, 0), auth)
	authID := auth.Bytes()
	connectionNonce := sequence(0x80, 8)
	lengthKey := vmess.KDF(key[:], vmess.KDFSaltConstVMessHeaderPayloadLengthAEADKey, authID, connectionNonce)[:16]
	lengthNonce := vmess.KDF(key[:], vmess.KDFSaltConstVMessHeaderPayloadLengthAEADIV, authID, connectionNonce)[:12]
	var lengthPlain [2]byte
	binary.BigEndian.PutUint16(lengthPlain[:], uint16(plain.Len()))
	length := seal(lengthKey, lengthNonce, lengthPlain[:], authID)
	headerKey := vmess.KDF(key[:], vmess.KDFSaltConstVMessHeaderPayloadAEADKey, authID, connectionNonce)[:16]
	headerNonce := vmess.KDF(key[:], vmess.KDFSaltConstVMessHeaderPayloadAEADIV, authID, connectionNonce)[:12]
	encrypted := seal(headerKey, headerNonce, plain.Bytes(), authID)
	header = append(header, authID...)
	header = append(header, length...)
	header = append(header, connectionNonce...)
	header = append(header, encrypted...)

	if c.padding && !c.masking {
		return header, nil
	}
	rand.Reader = bytes.NewReader(bytes.Repeat([]byte{0xd3}, 512))
	var bodyBuffer bytes.Buffer
	writer := vmess.CreateWriter(&bodyBuffer, nil, requestKey, requestIV, requestKey, requestIV, c.security, option)
	if _, err := writer.Write([]byte("wire-vector")); err != nil {
		panic(err)
	}
	first := bodyBuffer.Len()
	if c.seed < 18 {
		if _, err := writer.Write([]byte("next")); err != nil {
			panic(err)
		}
		fmt.Printf("extra_%s=%x\n", c.name, bodyBuffer.Bytes()[first:])
		// Xray 0afec660 AuthenticationWriter seals an empty chunk. sing's outer writer skips empty writes.
		var mask, pad sha3.ShakeHash
		if c.masking {
			mask = sha3.NewShake128()
			mask.Write(requestIV)
			if c.padding {
				pad = mask
			}
		}
		var frames bytes.Buffer
		chunks := vmess.NewStreamChunkWriter(&frames, mask, pad)
		if c.security == vmess.SecurityTypeNone {
			for i := 0; i < 3; i++ {
				frames.Reset()
				chunks.Write([]byte{1})
			}
			raw := frames.Bytes()
			padding := len(raw) - 3
			binary.BigEndian.PutUint16(raw, binary.BigEndian.Uint16(raw)^uint16(1+padding)^uint16(padding))
			fmt.Printf("close_%s=%x%x\n", c.name, raw[:2], raw[3:])
		} else {
			var w *vmess.AEADWriter
			if c.security == vmess.SecurityTypeAes128Gcm {
				w = vmess.NewAes128GcmWriter(chunks, requestKey, requestIV)
			} else {
				w = vmess.NewChacha20Poly1305Writer(chunks, requestKey, requestIV)
			}
			for i := 0; i < 3; i++ {
				frames.Reset()
				b := buf.New()
				b.Resize(2, 0)
				if err := w.WriteBuffer(b); err != nil {
					panic(err)
				}
			}
			fmt.Printf("close_%s=%x\n", c.name, frames.Bytes())
		}
	}
	return header, bodyBuffer.Bytes()[:first]
}

func main() {
	key := sha256.Sum256(sequence(0x20, 16))
	iv := sha256.Sum256(sequence(0x10, 16))
	length := seal(vmess.KDF(key[:16], vmess.KDFSaltConstAEADRespHeaderLenKey)[:16], vmess.KDF(iv[:16], vmess.KDFSaltConstAEADRespHeaderLenIV)[:12], []byte{0, 4}, nil)
	for _, option := range []byte{0, 1, 5, 13} {
		response := seal(vmess.KDF(key[:16], vmess.KDFSaltConstAEADRespHeaderPayloadKey)[:16], vmess.KDF(iv[:16], vmess.KDFSaltConstAEADRespHeaderPayloadIV)[:12], []byte{0x5a, option, 0, 0}, nil)
		fmt.Printf("response_%d=%x%x\n", option, length, response)
	}
	fmt.Printf("# sing-box 0af5fae7c47d09682e4e53a077a58d9d463f524f; timestamp=%d; uuid=%s\n", timestamp, userID)
	securities := []struct {
		value byte
		name  string
	}{{vmess.SecurityTypeNone, "none"}, {vmess.SecurityTypeAes128Gcm, "aes"}, {vmess.SecurityTypeChacha20Poly1305, "chacha"}}
	commands := []struct {
		value byte
		name  string
	}{{vmess.CommandTCP, "tcp"}, {vmess.CommandUDP, "udp"}}
	options := []struct {
		masking, padding bool
		name             string
	}{{false, false, "plain"}, {true, false, "masked"}, {true, true, "padded"}}
	destinations := []M.Socksaddr{
		M.ParseSocksaddr("example.com:443"),
		M.ParseSocksaddr("192.0.2.1:443"),
		M.ParseSocksaddr("[2001:db8::1]:443"),
	}
	caseNumber := 0
	for si, security := range securities {
		for ci, command := range commands {
			for oi, option := range options {
				c := vmessCase{name: fmt.Sprintf("%s_%s_%s", security.name, command.name, option.name), seed: caseNumber, security: security.value, securityName: security.name, command: command.value, commandName: command.name, masking: option.masking, padding: option.padding, destination: destinations[(si+ci+oi)%len(destinations)]}
				caseNumber++
				header, body := makeVMess(c)
				fmt.Printf("vmess_%s_header=%x\n", c.name, header)
				fmt.Printf("vmess_%s_body=%x\n", c.name, body)
			}
		}
	}

	for i, raw := range [][]byte{{0, 53, 2, 0}, append([]byte{0, 53, 2, 255}, bytes.Repeat([]byte{'n'}, 255)...), {0, 53, 2, 1, 255}, {0, 53, 9}, {0, 53, 2, 10, 'x'}, nil} {
		c := vmessCase{seed: 30 + i, security: vmess.SecurityTypeAes128Gcm, command: vmess.CommandTCP, rawAddress: raw, padding: raw == nil, destination: M.ParseSocksaddr("example.com:443")}
		header, _ := makeVMess(c)
		fmt.Printf("edge_%d=%x\n", i, header)
	}
	for truncation := 0; ; truncation++ {
		c := vmessCase{name: fmt.Sprintf("truncation_%d", truncation), seed: 100 + truncation, security: vmess.SecurityTypeAes128Gcm, command: vmess.CommandTCP, masking: true, padding: true, destination: M.ParseSocksaddr("192.0.2.1:443")}
		header, _ := makeVMess(c)
		if truncation >= len(header) {
			break
		}
		fmt.Printf("vmess_truncation_%d=%x\n", truncation, header)
	}

	for _, command := range []struct {
		value byte
		name  string
	}{{vmess.CommandTCP, "tcp"}, {vmess.CommandUDP, "udp"}} {
		for _, target := range []struct{ value, name string }{{"example.com:443", "domain"}, {"192.0.2.1:443", "ipv4"}, {"[2001:db8::1]:443", "ipv6"}} {
			var wire bytes.Buffer
			request := vless.Request{UUID: uuid.FromStringOrNil(userID), Command: command.value, Destination: M.ParseSocksaddr(target.value)}
			if err := vless.WriteRequest(&wire, request, nil); err != nil {
				panic(err)
			}
			fmt.Printf("vless_%s_%s=%x\n", command.name, target.name, wire.Bytes())
		}
	}

	for _, cmd := range []byte{vmess.CommandTCP, vmess.CommandMux} {
		var wire bytes.Buffer
		req := vless.Request{UUID: uuid.FromStringOrNil(userID), Command: cmd}
		if cmd == vmess.CommandTCP {
			req.Flow = vless.FlowVision
			req.Destination = M.ParseSocksaddr("example.com:443")
		}
		if err := vless.WriteRequest(&wire, req, nil); err != nil {
			panic(err)
		}
		fmt.Printf("addon_%d=%x\n", cmd, wire.Bytes())
	}
	for _, size := range []int{0, 255} {
		name := bytes.Repeat([]byte{'n'}, size)
		request := buf.New()
		request.WriteByte(0)
		request.Write(uuid.FromStringOrNil(userID).Bytes())
		request.WriteByte(0)
		request.WriteByte(vmess.CommandTCP)
		binary.Write(request, binary.BigEndian, uint16(53))
		request.WriteByte(2)
		M.WriteSocksString(request, string(name))
		fmt.Printf("vless_tcp_domain_%d=%x\n", size, request.Bytes())
	}
	for _, invalid := range []struct {
		name        string
		addressType byte
		domain      []byte
	}{{"non_utf8", 2, []byte{0xff}}, {"unknown_address", 9, nil}} {
		request := buf.New()
		request.WriteByte(0)
		request.Write(uuid.FromStringOrNil(userID).Bytes())
		request.WriteByte(0)
		request.WriteByte(vmess.CommandTCP)
		binary.Write(request, binary.BigEndian, uint16(53))
		request.WriteByte(invalid.addressType)
		if invalid.addressType == 2 {
			M.WriteSocksString(request, string(invalid.domain))
		}
		fmt.Printf("vless_tcp_%s=%x\n", invalid.name, request.Bytes())
	}
	for _, response := range [][]byte{{0, 0}, {0, 2, 0x0a, 0}} {
		if err := vless.ReadResponse(bytes.NewReader(response)); err != nil {
			panic(err)
		}
		fmt.Printf("vless_response_%d=%x\n", len(response), response)
	}

	for _, target := range []struct{ value, name string }{{"example.com:853", "domain"}, {"192.0.2.53:853", "ipv4"}, {"[2001:db8::53]:853", "ipv6"}} {
		destination := M.ParseSocksaddr(target.value)
		var socks, uotWire, vmessWire, tuicWire bytes.Buffer
		if err := M.SocksaddrSerializer.WriteAddrPort(&socks, destination); err != nil {
			panic(err)
		}
		if err := uot.AddrParser.WriteAddrPort(&uotWire, destination); err != nil {
			panic(err)
		}
		if err := vmess.AddressSerializer.WriteAddrPort(&vmessWire, destination); err != nil {
			panic(err)
		}
		tuicSerializer := M.NewSerializer(M.AddressFamilyByte(0, M.AddressFamilyFqdn), M.AddressFamilyByte(1, M.AddressFamilyIPv4), M.AddressFamilyByte(2, M.AddressFamilyIPv6), M.AddressFamilyByte(0xff, M.AddressFamilyEmpty))
		if err := tuicSerializer.WriteAddrPort(&tuicWire, destination); err != nil {
			panic(err)
		}
		fmt.Printf("address_socks_%s=%x\n", target.name, socks.Bytes())
		fmt.Printf("address_uot_%s=%x\n", target.name, uotWire.Bytes())
		fmt.Printf("address_vmess_%s=%x\n", target.name, vmessWire.Bytes())
		fmt.Printf("address_tuic_%s=%x\n", target.name, tuicWire.Bytes())
	}

	for _, size := range []int{0, 255} {
		name := bytes.Repeat([]byte{'n'}, size)
		socks, uotWire := buf.New(), buf.New()
		socks.WriteByte(3)
		M.WriteSocksString(socks, string(name))
		binary.Write(socks, binary.BigEndian, uint16(53))
		uotWire.WriteByte(2)
		M.WriteSocksString(uotWire, string(name))
		binary.Write(uotWire, binary.BigEndian, uint16(53))
		fmt.Printf("address_socks_domain_%d=%x\n", size, socks.Bytes())
		fmt.Printf("address_uot_domain_%d=%x\n", size, uotWire.Bytes())
	}
}
