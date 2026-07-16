/*
	wrpl-inspector: War Thunder replay inspection software
	Copyright (C) 2025 flexcoral

	This program is free software: you can redistribute it and/or modify
	it under the terms of the GNU Affero General Public License as published
	by the Free Software Foundation, either version 3 of the License, or
	(at your option) any later version.

	This program is distributed in the hope that it will be useful,
	but WITHOUT ANY WARRANTY; without even the implied warranty of
	MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
	GNU Affero General Public License for more details.

	You should have received a copy of the GNU Affero General Public License
	along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package inspector

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/maxsupermanhd/wrpl-inspector/v3/wrpl"
	"github.com/maxsupermanhd/wrpl-inspector/v3/wrpl/packet"
	packetmovement "github.com/maxsupermanhd/wrpl-inspector/v3/wrpl/packet/parser/movement"
)

type LoadedReplay struct {
	id       int
	Header   wrpl.WRPLHeader
	Settings []byte
	Packets  []packet.ParsedPacket
	Results  []byte
	Parsers  []packet.PacketParser
	Tabs     []Tab
}

func (rpl *LoadedReplay) GlobalStreamProvider() packet.PacketStreamProvider {
	return packet.NewStreamsProvider("Loaded replay", []packet.ParsedPacketStream{{
		Name:    "Replay packets",
		Packets: rpl.Packets,
	}})
}

func (ui *UI) loadReplay(r *wrpl.ReplayReader) error {
	defer r.Close()
	var err error

	loaded := &LoadedReplay{
		id:       ui.nextOpenID,
		Header:   r.Header,
		Settings: r.Settings,
		Results:  r.Results,
	}

	loaded.Parsers, loaded.Tabs = ui.ProcessReplayFn(loaded)

	loaded.Packets, err = packet.ParsePackets(packet.NewPacketStreamReader(r.PacketStream), loaded.Parsers)
	if err != nil {
		return err
	}

	for _, t := range loaded.Tabs {
		t.Init()
	}

	ui.opened = append(ui.opened, loaded)
	ui.nextOpenID++

	// find the paths parser
	for _, parser := range loaded.Parsers {
		if pathsParser, ok := parser.(*packetmovement.PositionRetainerParser); ok {
			// save paths to file
			err = savePathsToFile(pathsParser, loaded.id)
			if err != nil {
				return err
			}
			break
		}
	}

	return nil
}

func savePathsToFile(parser *packetmovement.PositionRetainerParser, matchID int) error {
	// filter packets with signature of 0xF073 for client replays or 0xF073 for server replays

	dir := filepath.Join("..", "..", ".replays", "paths")

	// mkdir if not exists
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	// create file if not exists, then open to append
	filePath := filepath.Join(dir, strconv.Itoa(matchID)+".json")
	file, err := os.OpenFile(
		filePath,
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644,
	)

	if err != nil {
		return err
	}
	defer file.Close()

	jsonBytes, err := json.MarshalIndent(parser.Paths, "", "    ")
	if err != nil {
		return err
	}

	_, err = file.Write(jsonBytes)
	if err != nil {
		return err
	}

	return nil
}

func (ui *UI) loadReplayFromPath(p string) error {
	replayBytes, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	rpl, err := wrpl.OpenReplay(bytes.NewReader(replayBytes), true, true, true)
	if err != nil {
		return err
	}
	return ui.loadReplay(rpl)
}

func (ui *UI) loadReplayMultipartDir(dirPath string) error {
	dirEntries, err := os.ReadDir(dirPath)
	if err != nil {
		return err
	}
	parts := [][]byte{}
	for _, v := range dirEntries {
		if v.IsDir() {
			continue
		}
		if !strings.HasSuffix(v.Name(), ".wrpl") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dirPath, v.Name()))
		if err != nil {
			return err
		}
		parts = append(parts, b)
	}
	rpl, err := wrpl.OpenPartedReplay(parts)
	if err != nil {
		return err
	}
	return ui.loadReplay(rpl)
}
