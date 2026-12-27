package controller

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"time"
)

func mitmFlowsPath() string {
	if p := os.Getenv("MITM_FLOWS_PATH"); p != "" {
		return p
	}
	return "/opt/cve-2026-114015-data/flows.jsonl"
}

// readTailLines returns up to limit most recent non-empty lines, newest first.
func readTailLines(path string, limit int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	const maxRead = 16 * 1024 * 1024
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := int64(0)
	if info.Size() > maxRead {
		off = info.Size() - maxRead
	}
	if _, err := f.Seek(off, 0); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	var all []string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) != "" {
			all = append(all, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all, nil
}

func mitmFlowSummary(m map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"id":             m["id"],
		"ts":             m["ts"],
		"client":         m["client"],
		"host":           m["host"],
		"method":         m["method"],
		"path":           m["path"],
		"url":            m["url"],
		"http":           m["http"],
		"status":         m["status"],
		"websocket":      m["websocket"],
		"note":           m["note"],
		"error":          m["error"],
		"req_body_size":  m["req_body_size"],
		"resp_body_size": m["resp_body_size"],
	}
}

// MitmFlowsList returns a collapsed list (no headers/bodies) of captured flows.
func MitmFlowsList(limit int, hostFilter string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	lines, err := readTailLines(mitmFlowsPath(), limit)
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	flows := make([]map[string]interface{}, 0, len(lines))
	for _, line := range lines {
		var m map[string]interface{}
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if hostFilter != "" {
			h, _ := m["host"].(string)
			if !strings.Contains(strings.ToLower(h), strings.ToLower(hostFilter)) {
				continue
			}
		}
		flows = append(flows, mitmFlowSummary(m))
	}
	var size int64
	if info, err := os.Stat(mitmFlowsPath()); err == nil {
		size = info.Size()
	}
	responseBody.Data = map[string]interface{}{
		"flows":    flows,
		"fileSize": size,
		"path":     mitmFlowsPath(),
	}
	return &responseBody
}

// MitmFlowDetail returns the full captured flow (headers + bodies) by id.
func MitmFlowDetail(id string) *ResponseBody {
	responseBody := ResponseBody{Msg: "success"}
	defer TimeCost(time.Now(), &responseBody)
	if id == "" {
		responseBody.Msg = "missing id"
		return &responseBody
	}
	lines, err := readTailLines(mitmFlowsPath(), 3000)
	if err != nil {
		responseBody.Msg = err.Error()
		return &responseBody
	}
	for _, line := range lines {
		var m map[string]interface{}
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if mid, _ := m["id"].(string); mid == id {
			responseBody.Data = m
			return &responseBody
		}
	}
	responseBody.Msg = "flow not found"
	return &responseBody
}
