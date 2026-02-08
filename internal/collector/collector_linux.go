//go:build linux

package collector

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/karol-broda/snitch/internal/errutil"
	"github.com/m-lab/tcp-info/inetdiag"
	"github.com/m-lab/tcp-info/tcp"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// set SNITCH_DEBUG_TIMING=1 to enable timing diagnostics
var debugTiming = os.Getenv("SNITCH_DEBUG_TIMING") != ""

func logTiming(label string, start time.Time, extra ...string) {
	if !debugTiming {
		return
	}
	elapsed := time.Since(start)
	if len(extra) > 0 {
		fmt.Fprintf(os.Stderr, "[timing] %s: %v (%s)\n", label, elapsed, extra[0])
	} else {
		fmt.Fprintf(os.Stderr, "[timing] %s: %v\n", label, elapsed)
	}
}

// userCache caches uid to username mappings to avoid repeated lookups
var userCache = struct {
	sync.RWMutex
	m map[int]string
}{m: make(map[int]string)}

func lookupUsername(uid int) string {
	userCache.RLock()
	if username, exists := userCache.m[uid]; exists {
		userCache.RUnlock()
		return username
	}
	userCache.RUnlock()

	start := time.Now()
	username := strconv.Itoa(uid)
	u, err := user.LookupId(strconv.Itoa(uid))
	if err == nil && u != nil {
		username = u.Username
	}
	elapsed := time.Since(start)
	if debugTiming && elapsed > 10*time.Millisecond {
		fmt.Fprintf(os.Stderr, "[timing] user.LookupId(%d) slow: %v\n", uid, elapsed)
	}

	userCache.Lock()
	userCache.m[uid] = username
	userCache.Unlock()

	return username
}

// DefaultCollector implements the Collector interface using /proc filesystem
type DefaultCollector struct{}

// GetConnections fetches all network connections by parsing /proc files
func (dc *DefaultCollector) GetConnections() ([]Connection, error) {
	totalStart := time.Now()
	defer func() { logTiming("GetConnections total", totalStart) }()

	inodeStart := time.Now()
	inodeMap, err := buildInodeToProcessMap()
	logTiming("buildInodeToProcessMap", inodeStart, fmt.Sprintf("%d inodes", len(inodeMap)))
	if err != nil {
		return nil, fmt.Errorf("failed to build inode map: %w", err)
	}

	var connections []Connection

	// Try netlink for TCP (much richer data)
	netlinkStart := time.Now()
	tcpConns, err := getTCPConnectionsNetlink(inodeMap)
	logTiming("getTCPConnectionsNetlink", netlinkStart, fmt.Sprintf("%d TCP connections", len(tcpConns)))

	if err != nil {
		// Fallback to /proc parsing if netlink fails
		parseStart := time.Now()
		tcpConns, err = parseProcNet("/proc/net/tcp", "tcp", 4, inodeMap)
		if err == nil {
			connections = append(connections, tcpConns...)
		}

		tcpConns6, err := parseProcNet("/proc/net/tcp6", "tcp6", 6, inodeMap)
		if err == nil {
			connections = append(connections, tcpConns6...)
		}
		logTiming("parseProcNet TCP fallback", parseStart)
	} else {
		connections = append(connections, tcpConns...)
	}

	// UDP still uses /proc (netlink INET_DIAG doesn't provide useful extra info for UDP)
	parseStart := time.Now()
	udpConns, err := parseProcNet("/proc/net/udp", "udp", 4, inodeMap)
	if err == nil {
		connections = append(connections, udpConns...)
	}

	udpConns6, err := parseProcNet("/proc/net/udp6", "udp6", 6, inodeMap)
	if err == nil {
		connections = append(connections, udpConns6...)
	}
	logTiming("parseProcNet UDP", parseStart, fmt.Sprintf("%d UDP connections", len(udpConns)+len(udpConns6)))

	return connections, nil
}

// getTCPConnectionsNetlink uses netlink INET_DIAG to get TCP connections with full stats
func getTCPConnectionsNetlink(inodeMap map[int64]*processInfo) ([]Connection, error) {
	// Create netlink socket
	s, err := nl.Subscribe(unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, fmt.Errorf("failed to create netlink socket: %w", err)
	}
	defer s.Close()

	var allConns []Connection

	// Get IPv4 TCP connections
	ipv4Conns, err := queryTCPSockets(s, unix.AF_INET, inodeMap)
	if err == nil {
		allConns = append(allConns, ipv4Conns...)
	}

	// Get IPv6 TCP connections
	ipv6Conns, err := queryTCPSockets(s, unix.AF_INET6, inodeMap)
	if err == nil {
		allConns = append(allConns, ipv6Conns...)
	}

	return allConns, nil
}

func queryTCPSockets(s *nl.NetlinkSocket, family uint8, inodeMap map[int64]*processInfo) ([]Connection, error) {
	// Build request for all TCP states with full info
	msg := inetdiag.NewReqV2(family, unix.IPPROTO_TCP, ^uint32(0)) // all states

	// Request all extended info
	msg.IDiagExt = (1 << (inetdiag.INET_DIAG_INFO - 1)) | // TCPInfo
		(1 << (inetdiag.INET_DIAG_MEMINFO - 1)) | // Memory info
		(1 << (inetdiag.INET_DIAG_SKMEMINFO - 1)) | // Socket memory
		(1 << (inetdiag.INET_DIAG_CONG - 1)) // Congestion algo

	req := nl.NewNetlinkRequest(
		inetdiag.SOCK_DIAG_BY_FAMILY,
		syscall.NLM_F_DUMP|syscall.NLM_F_REQUEST,
	)
	req.AddData(msg)

	// Send request
	if err := s.Send(req); err != nil {
		return nil, fmt.Errorf("failed to send netlink request: %w", err)
	}

	// Receive responses
	msgs, _, err := s.Receive()
	if err != nil {
		return nil, fmt.Errorf("failed to receive netlink response: %w", err)
	}

	var connections []Connection
	ipVersion := 4
	if family == unix.AF_INET6 {
		ipVersion = 6
	}

	// Parse each message
	for _, msg := range msgs {
		if msg.Header.Type == unix.NLMSG_DONE {
			break
		}
		if msg.Header.Type == unix.NLMSG_ERROR {
			continue
		}

		conn, err := parseNetlinkMessage(msg.Data, ipVersion, inodeMap)
		if err != nil {
			continue
		}

		connections = append(connections, conn)
	}

	return connections, nil
}

func parseNetlinkMessage(data []byte, ipVersion int, inodeMap map[int64]*processInfo) (Connection, error) {
	// Split into InetDiagMsg and attributes
	rawMsg, attrData := inetdiag.SplitInetDiagMsg(data)
	if rawMsg == nil {
		return Connection{}, fmt.Errorf("failed to split message")
	}

	// Parse the InetDiagMsg
	diagMsg, err := rawMsg.Parse()
	if err != nil {
		return Connection{}, fmt.Errorf("failed to parse InetDiagMsg: %w", err)
	}

	// Get socket addresses
	sockID := diagMsg.ID.GetSockID()

	proto := "tcp"
	if ipVersion == 6 {
		proto = "tcp6"
	}

	conn := Connection{
		TS:        time.Now(),
		Proto:     proto,
		IPVersion: fmt.Sprintf("IPv%d", ipVersion),
		State:     getTCPStateName(diagMsg.IDiagState),
		Laddr:     sockID.SrcIP,
		Lport:     int(sockID.SPort),
		Raddr:     sockID.DstIP,
		Rport:     int(sockID.DPort),
		Inode:     int64(diagMsg.IDiagInode),
	}

	// Match to process via inode
	if procInfo, exists := inodeMap[conn.Inode]; exists {
		conn.PID = procInfo.pid
		conn.Process = procInfo.command
		conn.Cmdline = procInfo.cmdline
		conn.Cwd = procInfo.cwd
		conn.UID = procInfo.uid
		conn.User = procInfo.user
	}

	conn.Interface = guessNetworkInterface(conn.Laddr)

	// Parse attributes for extended TCP info
	attrs := parseAttributes(attrData)
	for _, attr := range attrs {
		switch attr.Type {
		case inetdiag.INET_DIAG_INFO:
			// Parse TCPInfo
			if tcpInfo := parseTCPInfo(attr.Data); tcpInfo != nil {
				enrichWithTCPInfo(&conn, tcpInfo)
			}
		case inetdiag.INET_DIAG_MEMINFO:
			// Parse memory info if needed
		case inetdiag.INET_DIAG_CONG:
			// Parse congestion control algorithm name
			if len(attr.Data) > 0 {
				conn.CongestionAlgo = string(bytes.TrimRight(attr.Data, "\x00"))
			}
		}
	}

	return conn, nil
}

func enrichWithTCPInfo(conn *Connection, ti *tcp.LinuxTCPInfo) {
	// Populate old RttMs field (milliseconds) for backward compatibility
	conn.RttMs = float64(ti.RTT) / 1000.0

	// Populate old byte counter fields
	conn.RxBytes = int64(ti.BytesReceived)
	conn.TxBytes = int64(ti.BytesSent)

	// New latency metrics (microseconds)
	conn.RTT = uint32(ti.RTT)
	conn.RTTVar = uint32(ti.RTTVar)
	conn.MinRTT = uint32(ti.MinRTT)

	// Send rate metrics
	conn.PacingRate = uint64(ti.PacingRate)
	conn.MaxPacingRate = uint64(ti.MaxPacingRate)
	conn.DeliveryRate = uint64(ti.DeliveryRate)

	// Window and congestion metrics
	conn.SendMSS = uint32(ti.SndMSS)
	conn.RecvMSS = uint32(ti.RcvMSS)
	conn.CWND = ti.SndCwnd
	conn.SSThresh = ti.SndSsThresh

	// Byte counters (new fields)
	conn.BytesAcked = uint64(ti.BytesAcked)
	conn.BytesSent = uint64(ti.BytesSent)
	conn.BytesReceived = uint64(ti.BytesReceived)

	// Reliability metrics
	conn.Retransmits = uint32(ti.Retransmits)
	conn.TotalRetrans = ti.TotalRetrans
	conn.LostPackets = ti.Lost
}

// Simple attribute structure
type Attribute struct {
	Type uint16
	Data []byte
}

func parseAttributes(data []byte) []Attribute {
	var attrs []Attribute

	for len(data) >= 4 {
		// Read attribute length and type
		length := binary.LittleEndian.Uint16(data[0:2])
		attrType := binary.LittleEndian.Uint16(data[2:4])

		if length < 4 || int(length) > len(data) {
			break
		}

		// Extract attribute data (skip the 4-byte header)
		attrData := data[4:length]

		attrs = append(attrs, Attribute{
			Type: attrType,
			Data: attrData,
		})

		// Move to next attribute (aligned to 4 bytes)
		aligned := (length + 3) & ^uint16(3)
		data = data[aligned:]
	}

	return attrs
}

func parseTCPInfo(data []byte) *tcp.LinuxTCPInfo {
	if len(data) < int(unsafe.Sizeof(tcp.LinuxTCPInfo{})) {
		return nil
	}

	// Cast the byte slice to LinuxTCPInfo struct
	return (*tcp.LinuxTCPInfo)(unsafe.Pointer(&data[0]))
}

func getTCPStateName(state uint8) string {
	tcpStates := map[uint8]string{
		1:  "ESTABLISHED",
		2:  "SYN_SENT",
		3:  "SYN_RECV",
		4:  "FIN_WAIT1",
		5:  "FIN_WAIT2",
		6:  "TIME_WAIT",
		7:  "CLOSE",
		8:  "CLOSE_WAIT",
		9:  "LAST_ACK",
		10: "LISTEN",
		11: "CLOSING",
	}

	if name, exists := tcpStates[state]; exists {
		return name
	}
	return "UNKNOWN"
}

// GetAllConnections returns both network and Unix domain socket connections
func GetAllConnections() ([]Connection, error) {
	networkConns, err := GetConnections()
	if err != nil {
		return nil, err
	}

	unixConns, err := GetUnixSockets()
	if err == nil {
		networkConns = append(networkConns, unixConns...)
	}

	return networkConns, nil
}

type processInfo struct {
	pid     int
	command string
	cmdline string
	cwd     string
	uid     int
	user    string
}

type inodeEntry struct {
	inode int64
	info  *processInfo
}

func buildInodeToProcessMap() (map[int64]*processInfo, error) {
	readDirStart := time.Now()
	procDir, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer errutil.Close(procDir)

	entries, err := procDir.Readdir(-1)
	if err != nil {
		return nil, err
	}

	// collect pids first
	pids := make([]int, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		pids = append(pids, pid)
	}
	logTiming("  readdir /proc", readDirStart, fmt.Sprintf("%d pids", len(pids)))

	// process pids in parallel with limited concurrency
	scanStart := time.Now()
	const numWorkers = 8
	pidChan := make(chan int, len(pids))
	resultChan := make(chan []inodeEntry, len(pids))

	var totalFDs atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pid := range pidChan {
				entries := scanProcessSockets(pid)
				if len(entries) > 0 {
					totalFDs.Add(int64(len(entries)))
					resultChan <- entries
				}
			}
		}()
	}

	for _, pid := range pids {
		pidChan <- pid
	}
	close(pidChan)

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	inodeMap := make(map[int64]*processInfo)
	for entries := range resultChan {
		for _, e := range entries {
			inodeMap[e.inode] = e.info
		}
	}
	logTiming("  scan all processes", scanStart, fmt.Sprintf("%d socket fds scanned", totalFDs.Load()))

	return inodeMap, nil
}

func scanProcessSockets(pid int) []inodeEntry {
	start := time.Now()

	procInfo, err := getProcessInfo(pid)
	if err != nil {
		return nil
	}

	pidStr := strconv.Itoa(pid)
	fdDir := filepath.Join("/proc", pidStr, "fd")
	fdEntries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil
	}

	var results []inodeEntry
	for _, fdEntry := range fdEntries {
		fdPath := filepath.Join(fdDir, fdEntry.Name())
		link, err := os.Readlink(fdPath)
		if err != nil {
			continue
		}

		if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			inodeStr := link[8 : len(link)-1]
			inode, err := strconv.ParseInt(inodeStr, 10, 64)
			if err != nil {
				continue
			}
			results = append(results, inodeEntry{inode: inode, info: procInfo})
		}
	}

	elapsed := time.Since(start)
	if debugTiming && elapsed > 20*time.Millisecond {
		fmt.Fprintf(os.Stderr, "[timing] slow process scan: pid=%d (%s) fds=%d time=%v\n",
			pid, procInfo.command, len(fdEntries), elapsed)
	}

	return results
}

func getProcessInfo(pid int) (*processInfo, error) {
	info := &processInfo{pid: pid}
	pidStr := strconv.Itoa(pid)

	commPath := filepath.Join("/proc", pidStr, "comm")
	commData, err := os.ReadFile(commPath)
	if err == nil && len(commData) > 0 {
		info.command = strings.TrimSpace(string(commData))
	}

	cmdlinePath := filepath.Join("/proc", pidStr, "cmdline")
	cmdlineData, err := os.ReadFile(cmdlinePath)
	if err == nil && len(cmdlineData) > 0 {
		parts := bytes.Split(cmdlineData, []byte{0})
		var args []string
		for _, p := range parts {
			if len(p) > 0 {
				args = append(args, string(p))
			}
		}
		info.cmdline = strings.Join(args, " ")

		if info.command == "" && len(parts) > 0 && len(parts[0]) > 0 {
			fullPath := string(parts[0])
			baseName := filepath.Base(fullPath)
			if strings.Contains(baseName, " ") {
				baseName = strings.Fields(baseName)[0]
			}
			info.command = baseName
		}
	} else if info.command == "" {
		return nil, err
	}

	cwdPath := filepath.Join("/proc", pidStr, "cwd")
	cwdLink, err := os.Readlink(cwdPath)
	if err == nil {
		info.cwd = cwdLink
	}

	statusPath := filepath.Join("/proc", pidStr, "status")
	statusFile, err := os.Open(statusPath)
	if err != nil {
		return info, nil
	}
	defer errutil.Close(statusFile)

	scanner := bufio.NewScanner(statusFile)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				uid, err := strconv.Atoi(fields[1])
				if err == nil {
					info.uid = uid
					info.user = lookupUsername(uid)
				}
			}
			break
		}
	}

	return info, nil
}

// parseProcNet is kept as fallback for TCP and for UDP
func parseProcNet(path, proto string, ipVersion int, inodeMap map[int64]*processInfo) ([]Connection, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer errutil.Close(file)

	var connections []Connection
	scanner := bufio.NewScanner(file)

	scanner.Scan()

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		localAddr, localPort, err := parseHexAddr(fields[1])
		if err != nil {
			continue
		}

		remoteAddr, remotePort, err := parseHexAddr(fields[2])
		if err != nil {
			continue
		}

		stateHex := fields[3]
		state := parseState(stateHex, proto)

		inode, _ := strconv.ParseInt(fields[9], 10, 64)

		// refine udp state: if unconnected and remote is wildcard, it's listening
		if strings.HasPrefix(proto, "udp") && state == "UNCONNECTED" {
			if remoteAddr == "*" && remotePort == 0 {
				state = "LISTEN"
			}
		}

		conn := Connection{
			TS:        time.Now(),
			Proto:     proto,
			IPVersion: fmt.Sprintf("IPv%d", ipVersion),
			State:     state,
			Laddr:     localAddr,
			Lport:     localPort,
			Raddr:     remoteAddr,
			Rport:     remotePort,
			Inode:     inode,
		}

		if procInfo, exists := inodeMap[inode]; exists {
			conn.PID = procInfo.pid
			conn.Process = procInfo.command
			conn.Cmdline = procInfo.cmdline
			conn.Cwd = procInfo.cwd
			conn.UID = procInfo.uid
			conn.User = procInfo.user
		}

		conn.Interface = guessNetworkInterface(localAddr)

		connections = append(connections, conn)
	}

	return connections, scanner.Err()
}

func parseState(hexState, proto string) string {
	state, err := strconv.ParseInt(hexState, 16, 32)
	if err != nil {
		return ""
	}

	if strings.HasPrefix(proto, "tcp") {
		return getTCPStateName(uint8(state))
	}

	// udp states - udp is connectionless so the kernel reuses tcp state values
	// with different meanings:
	// 0x07 (TCP_CLOSE) = unconnected socket, typically bound and listening
	// 0x01 (TCP_ESTABLISHED) = "connected" socket (connect() was called)
	udpStates := map[int64]string{
		0x01: "ESTABLISHED",
		0x07: "UNCONNECTED",
	}

	if s, exists := udpStates[state]; exists {
		return s
	}

	return ""
}

func parseHexAddr(hexAddr string) (string, int, error) {
	parts := strings.Split(hexAddr, ":")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid address format")
	}

	hexIP := parts[0]

	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, err
	}

	if len(hexIP) == 8 {
		ip1, _ := strconv.ParseInt(hexIP[6:8], 16, 32)
		ip2, _ := strconv.ParseInt(hexIP[4:6], 16, 32)
		ip3, _ := strconv.ParseInt(hexIP[2:4], 16, 32)
		ip4, _ := strconv.ParseInt(hexIP[0:2], 16, 32)
		addr := fmt.Sprintf("%d.%d.%d.%d", ip1, ip2, ip3, ip4)

		if addr == "0.0.0.0" {
			addr = "*"
		}

		return addr, int(port), nil
	} else if len(hexIP) == 32 {
		var ipv6Parts []string
		for i := 0; i < 32; i += 8 {
			word := hexIP[i : i+8]
			p1 := word[6:8] + word[4:6] + word[2:4] + word[0:2]
			ipv6Parts = append(ipv6Parts, p1)
		}

		fullAddr := strings.Join(ipv6Parts, "")
		var formatted []string
		for i := 0; i < len(fullAddr); i += 4 {
			formatted = append(formatted, fullAddr[i:i+4])
		}
		addr := strings.Join(formatted, ":")

		addr = simplifyIPv6(addr)

		if addr == "::" || addr == "0:0:0:0:0:0:0:0" {
			addr = "*"
		}

		return addr, int(port), nil
	}

	return "", 0, fmt.Errorf("unsupported address format")
}

func GetUnixSockets() ([]Connection, error) {
	connections := []Connection{}

	file, err := os.Open("/proc/net/unix")
	if err != nil {
		return connections, nil
	}
	defer errutil.Close(file)

	scanner := bufio.NewScanner(file)
	scanner.Scan()

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}

		inode, _ := strconv.ParseInt(fields[6], 10, 64)
		path := ""
		if len(fields) > 7 {
			path = fields[7]
		}

		conn := Connection{
			TS:        time.Now(),
			Proto:     "unix",
			Laddr:     path,
			Raddr:     "",
			State:     "CONNECTED",
			Inode:     inode,
			Interface: "unix",
		}

		connections = append(connections, conn)
	}

	return connections, nil
}
