package ctaphid

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"strconv"
	"testing"
)

// longResponse frames a response without NewMessage, which rejects lengths
// above the CTAPHID limit.
func longResponse(length int) (raw, payload []byte) {
	payload = make([]byte, length)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	cid := []byte{1, 2, 3, 4}

	first := make([]byte, hidPacketSize)
	copy(first, cid)
	first[4] = byte(CTAPHID_CBOR) | INIT_PACKET_BIT
	binary.BigEndian.PutUint16(first[5:], uint16(length))
	sent := copy(first[initPacketHeaderSize:], payload)
	raw = append(raw, first...)

	for index := 0; sent < length; index++ {
		packet := make([]byte, hidPacketSize)
		copy(packet, cid)
		packet[4] = byte(index % 128)
		sent += copy(packet[continuationPacketHeaderSize:], payload[sent:])
		raw = append(raw, packet...)
	}

	return raw, payload
}

// Yubico-specific: CTAP does not define messages above 7609 bytes for HID.
func TestMessage_ReadFromAcceptsResponsesAboveRequestLimit(t *testing.T) {
	for _, length := range []int{7609, 7610, 14800, math.MaxUint16} {
		t.Run(strconv.Itoa(length), func(t *testing.T) {
			raw, payload := longResponse(length)

			var message Message
			if _, err := message.ReadFrom(bytes.NewReader(raw)); err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}

			if !bytes.Equal(message.Payload(), payload) {
				t.Fatal("payload differs from the framed response")
			}
		})
	}
}

func TestMessage_ReadFromRejectsUnwrappedSequence(t *testing.T) {
	raw, _ := longResponse(7610)
	// The packet after sequence 127 must restart at 0.
	raw[129*hidPacketSize+4] = 1

	var message Message
	if _, err := message.ReadFrom(bytes.NewReader(raw)); !errors.Is(err, ErrInvalidResponseMessage) {
		t.Fatalf("ReadFrom error = %v, want %v", err, ErrInvalidResponseMessage)
	}
}
