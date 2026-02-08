package collector

import "time"

// Connection represents a network connection with process information
type Connection struct {
	// Original fields
	TS        time.Time `json:"ts"`
	PID       int       `json:"pid"`
	Process   string    `json:"process"`
	Cmdline   string    `json:"cmdline,omitempty"`
	Cwd       string    `json:"cwd,omitempty"`
	User      string    `json:"user"`
	UID       int       `json:"uid"`
	Proto     string    `json:"proto"`
	IPVersion string    `json:"ipversion"`
	State     string    `json:"state"`
	Laddr     string    `json:"laddr"`
	Lport     int       `json:"lport"`
	Raddr     string    `json:"raddr"`
	Rport     int       `json:"rport"`
	Interface string    `json:"interface"`
	RxBytes   int64     `json:"rx_bytes"`
	TxBytes   int64     `json:"tx_bytes"`
	RttMs     float64   `json:"rtt_ms"`
	Mark      string    `json:"mark"`
	Namespace string    `json:"namespace"`
	Inode     int64     `json:"inode"`

	// New TCP Latency Metrics (from INET_DIAG TCPInfo)
	RTT    uint32 `json:"rtt_us,omitempty"`     // Smoothed round-trip time (microseconds)
	RTTVar uint32 `json:"rttvar_us,omitempty"`  // RTT variance (microseconds)
	MinRTT uint32 `json:"min_rtt_us,omitempty"` // Minimum RTT observed (microseconds)

	// New TCP Send Rate Metrics (from TCPInfo)
	PacingRate    uint64 `json:"pacing_rate,omitempty"`     // Current pacing rate (bytes/sec)
	MaxPacingRate uint64 `json:"max_pacing_rate,omitempty"` // Maximum pacing rate (bytes/sec)
	DeliveryRate  uint64 `json:"delivery_rate,omitempty"`   // Recent goodput estimate (bytes/sec)

	// New TCP Window & Congestion Metrics
	SendMSS  uint32 `json:"send_mss,omitempty"` // Send maximum segment size
	RecvMSS  uint32 `json:"recv_mss,omitempty"` // Receive maximum segment size
	CWND     uint32 `json:"cwnd,omitempty"`     // Congestion window (packets)
	SSThresh uint32 `json:"ssthresh,omitempty"` // Slow-start threshold

	// New TCP Byte Counters
	BytesAcked    uint64 `json:"bytes_acked,omitempty"`    // Total bytes acknowledged
	BytesSent     uint64 `json:"bytes_sent,omitempty"`     // Total bytes sent
	BytesReceived uint64 `json:"bytes_received,omitempty"` // Total bytes received

	// New TCP Reliability Metrics
	Retransmits  uint32 `json:"retransmits,omitempty"`   // Current retransmit count
	TotalRetrans uint32 `json:"total_retrans,omitempty"` // Total retransmissions
	LostPackets  uint32 `json:"lost_packets,omitempty"`  // Lost packets count

	// New Congestion Control
	CongestionAlgo string `json:"congestion_algo,omitempty"` // e.g., "cubic", "bbr", "reno"
}

// GetPacingRateMbps returns pacing rate in Mbps
func (c *Connection) GetPacingRateMbps() float64 {
	return float64(c.PacingRate) * 8 / 1000000.0
}

// GetDeliveryRateMbps returns delivery rate in Mbps
func (c *Connection) GetDeliveryRateMbps() float64 {
	return float64(c.DeliveryRate) * 8 / 1000000.0
}

// HasTCPInfo returns true if this connection has TCP metrics
func (c *Connection) HasTCPInfo() bool {
	return c.RTT > 0 || c.PacingRate > 0 || c.DeliveryRate > 0
}
