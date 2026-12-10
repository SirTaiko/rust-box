// Test-only driver for the public API of the pinned, independently built peer.
// Its output holds behavioral measurements; the Rust binary has no Go dependency.
package main

import (
	"encoding/json"
	"fmt"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	reference "github.com/sagernet/sing-quic/congestion_meta2"
	"math/rand"
	"os"
	"time"
)

type rtt struct{ congestion.RTTStatsProvider }

func (rtt) MinRTT() time.Duration { return time.Millisecond * 40 }

type fixture struct {
	Steps  [][]any              `json:"steps"`
	States map[string][][]int64 `json:"states"`
	Draws  []int                `json:"draws"`
}

func main() {
	output := fixture{States: make(map[string][][]int64)}
	rng := rand.New(rand.NewSource(2026))
	for j := 0; j < 12; j++ {
		output.Draws = append(output.Draws, int(rng.Int31n(congestion.PacketsPerConnectionID))%7)
	}
	for _, name := range []string{"conservative", "standard", "aggressive"} {
		rand.Seed(2026)
		profile, err := reference.ParseProfile(name)
		if err != nil {
			panic(err)
		}
		b := reference.NewBbrSenderWithProfile(1200, profile)
		b.SetRTTStatsProvider(rtt{})
		event := func(op string, args ...int64) {
			if name != "conservative" {
				return
			}
			row := []any{op}
			for _, arg := range args {
				row = append(row, arg)
			}
			output.Steps = append(output.Steps, row)
		}
		sample := func() {
			slow, recovery := int64(0), int64(0)
			if b.InSlowStart() {
				slow = 1
			}
			if b.InRecovery() {
				recovery = 1
			}
			output.States[name] = append(output.States[name], []int64{int64(b.GetCongestionWindow()), int64(b.PacingRate()), slow, recovery})
			event("state")
		}
		sample()
		number := int64(0)
		t := int64(time.Hour)
		flight := int64(0)
		for round := 0; round < 24; round++ {
			if round == 8 {
				b.SetMaxDatagramSize(1400)
				event("mtu", 1400)
				sample()
			}
			if round == 16 {
				b.OnAppLimited(congestion.ByteCount(flight))
				event("app", flight)
			}
			if round == 18 {
				t += int64(time.Second * 11)
			}
			var ack []congestion.AckedPacketInfo
			var lost []congestion.LostPacketInfo
			for n := 0; n < 10; n++ {
				size := int64(1000)
				number++
				t += int64(time.Millisecond)
				b.OnPacketSent(monotime.Time(t), congestion.ByteCount(flight), congestion.PacketNumber(number), congestion.ByteCount(size), true)
				event("sent", t, flight, number, size)
				flight += size
				if round == 11 && n == 4 || round == 13 && n == 7 {
					lost = append(lost, congestion.LostPacketInfo{PacketNumber: congestion.PacketNumber(number), BytesLost: congestion.ByteCount(size)})
				} else {
					ack = append(ack, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(number), BytesAcked: congestion.ByteCount(size)})
				}
			}
			t += int64(40 * time.Millisecond)
			for _, p := range ack {
				event("acked", int64(p.PacketNumber), int64(p.BytesAcked))
			}
			for _, p := range lost {
				event("lost", int64(p.PacketNumber), int64(p.BytesLost))
			}
			b.OnCongestionEventEx(congestion.ByteCount(flight), monotime.Time(t), ack, lost)
			event("event", t, flight)
			b.OnPacketsLost(congestion.PacketNumber(number + 1))
			flight = 0
			sample()
		}
		// Keep packets in flight while reacting to delayed/compressed ACKs from nonuniform sends.
		var queue []congestion.AckedPacketInfo
		for batch := 0; batch < 32; batch++ {
			for j := 0; j < 8; j++ {
				size := int64(740 + (j%4)*120)
				number++
				t += int64((j + 1) * 25_000)
				b.OnPacketSent(monotime.Time(t), congestion.ByteCount(flight), congestion.PacketNumber(number), congestion.ByteCount(size), true)
				event("sent", t, flight, number, size)
				flight += size
				queue = append(queue, congestion.AckedPacketInfo{PacketNumber: congestion.PacketNumber(number), BytesAcked: congestion.ByteCount(size)})
			}
			t += int64(time.Millisecond * time.Duration(1+(batch%7)*3))
			if batch < 3 {
				continue
			}
			count := 8 + batch%3
			if count > len(queue) {
				count = len(queue)
			}
			delivered := queue[:count]
			queue = queue[count:]
			var lost []congestion.LostPacketInfo
			if batch%4 == 0 {
				l := delivered[len(delivered)-1]
				delivered = delivered[:len(delivered)-1]
				lost = append(lost, congestion.LostPacketInfo{PacketNumber: l.PacketNumber, BytesLost: l.BytesAcked})
				event("lost", int64(l.PacketNumber), int64(l.BytesAcked))
			}
			for _, a := range delivered {
				event("acked", int64(a.PacketNumber), int64(a.BytesAcked))
			}
			b.OnCongestionEventEx(congestion.ByteCount(flight), monotime.Time(t), delivered, lost)
			event("event", t, flight)
			sample()
			for _, a := range delivered {
				flight -= int64(a.BytesAcked)
			}
			for _, l := range lost {
				flight -= int64(l.BytesLost)
			}
			if len(queue) > 0 {
				b.OnPacketsLost(queue[0].PacketNumber)
			}
		}
	}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
