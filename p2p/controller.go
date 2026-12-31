// Copyright 2017-2018 DERO Project. All rights reserved.
// Use of this source code in any form is governed by RESEARCH license.
// license can be found in the LICENSE file.
// GPG: 0F39 E425 8C65 3947 702A  8234 08B2 0360 A03A 9DE8
//
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

package p2p

//import "os"
import "fmt"
import "net"
import "time"
import "sort"
import "strings"
import "math/big"
import "strconv"

//import "crypto/rsa"
import "crypto/ecdsa"
import "crypto/elliptic"

import "crypto/tls"
import "crypto/rand"
import "crypto/x509"
import "encoding/pem"
import "sync/atomic"
import "runtime/debug"

import "github.com/romana/rlog"
import log "github.com/sirupsen/logrus"

import "github.com/deroproject/derosuite/config"
import "github.com/deroproject/derosuite/globals"
import "github.com/deroproject/derosuite/blockchain"
import "github.com/deroproject/derosuite/metrics"

var chain *blockchain.Blockchain // external reference to chain

var P2P_Port int // this will be exported while doing handshake

var Exit_Event = make(chan bool) // causes all threads to exit
var Exit_In_Progress bool        // marks we are doing exit
var logger *log.Entry            // global logger, every logger in this package is a child of this
var sync_node bool               // whether sync mode is activated

var nonbanlist []string // any ips in this list will never be banned
// the list will include seed nodes, any nodes provided at command prompt

// seed_nodes is the merged seed list for this run: the built-in
// config.Mainnet_seed_nodes / config.Testnet_seed_nodes plus any
// --seed-node flags and --seed-nodes-file entries. It is resolved once in
// P2P_Init (see ConfiguredSeedNodes) and used for the nonbanlist, the
// initial bootstrap dial and maintain_seed_node_connection. It may be empty
// when no seeds are configured anywhere; every user must handle that.
var seed_nodes []string

// ConfiguredSeedNodes merges the built-in seed list for the current
// network with the operator-supplied --seed-node (repeatable) and
// --seed-nodes-file arguments, validating and de-duplicating the result.
// It is exported so the daemon can validate the flags and fail fast,
// before starting the blockchain; P2P_Init resolves the same list again.
// See config.SeedNodes and SEEDS.md.
func ConfiguredSeedNodes() ([]string, error) {
	var extra []string
	if value, ok := globals.Arguments["--seed-node"]; ok && value != nil {
		switch list := value.(type) {
		case []string: // docopt repeatable option
			extra = list
		case string:
			if list != "" {
				extra = []string{list}
			}
		default:
			return nil, fmt.Errorf("--seed-node has unexpected type %T", value)
		}
	}

	file := ""
	if value, ok := globals.Arguments["--seed-nodes-file"]; ok && value != nil {
		path, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("--seed-nodes-file has unexpected type %T", value)
		}
		file = path
	}

	return config.SeedNodes(globals.IsMainnet(), extra, file)
}

// Initialize P2P subsystem
func P2P_Init(params map[string]interface{}) error {
	logger = globals.Logger.WithFields(log.Fields{"com": "P2P"}) // all components must use this logger

	GetPeerID() // Initialize peer id once

	// parse node tag if availble
	if _, ok := globals.Arguments["--node-tag"]; ok {
		if globals.Arguments["--node-tag"] != nil {

			node_tag = globals.Arguments["--node-tag"].(string)
		}
	}

	// resolve the seed nodes for this run: built-in list merged with any
	// --seed-node / --seed-nodes-file given on the command line. A bad
	// entry or unreadable file is fatal to startup (returned as error)
	// rather than silently running with fewer seeds than configured.
	seeds, err := ConfiguredSeedNodes()
	if err != nil {
		logger.Errorf("Invalid seed node configuration: %s", err)
		return err
	}
	seed_nodes = seeds

	// permanently unban any seed nodes
	for i := range seed_nodes {
		nonbanlist = append(nonbanlist, strings.ToLower(seed_nodes[i]))
	}

	if len(seed_nodes) == 0 {
		network := "testnet"
		if globals.IsMainnet() {
			network = "mainnet"
		}
		logger.Warnf("No seed nodes configured for %s: this daemon cannot discover peers on its own. "+
			"Add seeds without recompiling with --seed-node=<host:port> (repeatable) or --seed-nodes-file=<path> "+
			"(one host:port per line), connect directly with --add-priority-node=<host:port>, "+
			"or compile real servers into config.Mainnet_seed_nodes/config.Testnet_seed_nodes. See SEEDS.md", network)
	} else {
		logger.Infof("Using %d seed node(s): %v", len(seed_nodes), seed_nodes)
	}

	chain = params["chain"].(*blockchain.Blockchain)
	load_ban_list()  // load ban list
	load_peer_list() // load old list if availble

	// if user provided a sync node, connect with it
	if _, ok := globals.Arguments["--sync-node"]; ok { // check if parameter is supported
		if globals.Arguments["--sync-node"].(bool) {
			sync_node = true
			// disable p2p port
			globals.Arguments["--p2p-bind"] = ":0"

			// disable all connections except seed nodes
			globals.Arguments["--add-exclusive-node"] = []string{"0.0.0.0:0"}
			globals.Arguments["--add-priority-node"] = []string{"0.0.0.0:0"}

			go maintain_seed_node_connection()

			logger.Warnf("Sync mode is enabled. Please remove this option after chain syncs successfully")
		}
	}

	// register the metrics with the metrics registry
	metrics.Registry.MustRegister(block_propagation)
	metrics.Registry.MustRegister(transaction_propagation)

	go P2P_Server_v2()        // start accepting connections
	go P2P_engine()           // start outgoing engine
	go syncroniser()          // start sync engine
	go clean_up_propagation() // clean up propagation map
	logger.Infof("P2P started")
	atomic.AddUint32(&globals.Subsystem_Active, 1) // increment subsystem
	return nil
}

// TODO we need to make sure that exclusive/priority nodes are never banned
func P2P_engine() {

	var end_point_list []string
	if _, ok := globals.Arguments["--add-exclusive-node"]; ok { // check if parameter is supported
		if globals.Arguments["--add-exclusive-node"] != nil {
			tmp_list := globals.Arguments["--add-exclusive-node"].([]string)
			for i := range tmp_list {
				end_point_list = append(end_point_list, tmp_list[i])
				nonbanlist = append(nonbanlist, tmp_list[i])
			}
		}
	}

	// all prority nodes will be always connected
	if _, ok := globals.Arguments["--add-priority-node"]; ok { // check if parameter is supported
		if globals.Arguments["--add-priority-node"] != nil {
			tmp_list := globals.Arguments["--add-priority-node"].([]string)
			for i := range tmp_list {
				end_point_list = append(end_point_list, tmp_list[i])
				nonbanlist = append(nonbanlist, tmp_list[i])
			}
		}
	}

	{ // remove duplicates if any
		sort.Strings(end_point_list)
	start_again: // this list is expected to be less  than 100
		for i := range end_point_list {
			if i > 0 && end_point_list[i-1] == end_point_list[i] {
				end_point_list = append(end_point_list[:i-1], end_point_list[i:]...)
				goto start_again
			}
		}
	}

	logger.Debugf("Priority list %+v", end_point_list)

	// maintain connection to exclusive/priority nodes
	for i := range end_point_list {
		go maintain_outgoing_priority_connection(end_point_list[i], false)
	}

	// do not create connections to peers , if requested
	if _, ok := globals.Arguments["--add-exclusive-node"]; ok && len(globals.Arguments["--add-exclusive-node"].([]string)) == 0 { // check if parameter is supported
		go maintain_connection_to_peers()  // maintain certain number of  connections for peer to peers
		go maintain_seed_node_connection() // maintain connection with atleast 1 seed node

		// this code only triggers when we do not have peer list
		if find_peer_to_connect(1) == nil { // either we donot have a peer list or everyone is banned
			// trigger connection to all seed nodes hoping some will be up
			// (no-op, with a warning already logged in P2P_Init, when no
			// seeds are configured)
			for i := range seed_nodes {
				go connect_with_endpoint(seed_nodes[i], true)
			}

		}

	}

}

// transport_description names the outbound transport for dial logs,
// tolerating a daemon that never ran globals.Initialize.
func transport_description() string {
	if globals.Transport != nil {
		return globals.Transport.Description
	}
	return "direct (transport not initialised)"
}

// parse_endpoint splits a peer endpoint ("host:port") WITHOUT
// resolving the host: no local DNS lookup may happen here, because
// .onion and .b32.i2p names only exist inside Tor/I2P, and resolving
// a clearnet hostname locally would leak the lookup (and the fact
// this node is about to connect) outside the selected transport.
// The host is handed to globals.Dialer unresolved; the transport
// (Tor/I2P SOCKS5 proxy, DVPN tunnel, or the direct dialer) is
// responsible for resolving it on its side.
//
// It returns the canonical endpoint string (lower-cased host,
// canonical port; IP literals in canonical form, so it matches the
// Addr.String() key used by the connection pool for IP peers) and
// the *net.TCPAddr Handle_Connection needs: the IP literal itself
// when the host is one, otherwise a 0.0.0.0:port placeholder, since
// a hostname/onion peer has no locally known IP. Note the
// placeholder means connection-pool duplicate detection by address
// cannot tell two same-port hostname peers apart; the endpoint
// string remains the identity for IsAddressConnected/Peer_SetFail,
// whose maps are keyed by the peer address string as configured or
// learned (see connection_pool.go and peer_pool.go).
func parse_endpoint(endpoint string) (string, *net.TCPAddr, error) {
	host, port_str, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil {
		return "", nil, err
	}
	if host == "" {
		return "", nil, fmt.Errorf("empty host in endpoint %q", endpoint)
	}
	port, err := strconv.Atoi(port_str)
	if err != nil || port < 1 || port > 65535 {
		return "", nil, fmt.Errorf("invalid port %q in endpoint %q", port_str, endpoint)
	}
	if ip := net.ParseIP(host); ip != nil {
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), &net.TCPAddr{IP: ip, Port: port}, nil
	}
	host = strings.ToLower(host)
	return net.JoinHostPort(host, strconv.Itoa(port)), &net.TCPAddr{IP: net.IPv4zero, Port: port}, nil
}

// will try to connect with given endpoint
// will block until the connection dies or is killed
func connect_with_endpoint(endpoint string, sync_node bool) {

	defer func() {
		if r := recover(); r != nil {
			rlog.Warnf("Recovered while handling connection, Stack trace below", r)
			rlog.Warnf("Stack trace  \n%s", debug.Stack())
		}
	}()

	// Parse only, never resolve: see parse_endpoint. The endpoint
	// string is dialed as-is through globals.Dialer so .onion /
	// .b32.i2p names reach the Tor/I2P SOCKS5 proxy unresolved.
	canonical_endpoint, remote_addr, err := parse_endpoint(endpoint)
	if err != nil {
		rlog.Warnf("Invalid peer endpoint %q: %s", endpoint, err.Error())
		return
	}
	endpoint = canonical_endpoint

	// check whether are already connected to this address if yes, return
	if IsAddressConnected(endpoint) {
		return
	}

	// Dial through the selected transport (direct, Tor, I2P, SOCKS5
	// and/or DVPN). Proxy/DVPN transports fail closed: an error here
	// is never retried with a direct connection.
	conn, err := globals.Dialer.Dial("tcp", endpoint)
	if err != nil {
		rlog.Warnf("Dial to %s failed via transport [%s]: %s", endpoint, transport_description(), err.Error())
		Peer_SetFail(endpoint) // update peer list as we see
		return
	}

	// Only a direct clearnet dial returns a *net.TCPConn; a
	// connection through a SOCKS5 proxy or the DVPN tunnel is some
	// other net.Conn, so keepalive tuning applies only when the
	// assertion succeeds (a hard assertion here used to panic on
	// proxied connections).
	if tcpc, ok := conn.(*net.TCPConn); ok {
		// detection time: tcp_keepalive_time + tcp_keepalive_probes + tcp_keepalive_intvl
		// default on linux:  30 + 8 * 30
		// default on osx:    30 + 8 * 75
		tcpc.SetKeepAlive(true)
		tcpc.SetKeepAlivePeriod(8 * time.Second)
		tcpc.SetLinger(0) // discard any pending data
	}

	// upgrade connection TO TLS ( tls.Dial does NOT support proxy)
	// TODO we need to choose fastest cipher here ( so both clients/servers are not loaded)
	conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true})

	// success is setup after handshake is done
	rlog.Debugf("Connection established to %s via transport [%s]", endpoint, transport_description())
	Handle_Connection(conn, remote_addr, false, sync_node) // handle  connection
}

// maintains a persistant connection to endpoint
// if connection drops, tries again after 4 secs
func maintain_outgoing_priority_connection(endpoint string, sync_node bool) {
	for {
		select {
		case <-Exit_Event:
			return
		case <-time.After(4 * time.Second):
		}
		connect_with_endpoint(endpoint, sync_node)
	}
}

// this will maintain connection to 1 seed node randomly
func maintain_seed_node_connection() {
	for {

		select {
		case <-Exit_Event:
			return
		case <-time.After(2 * time.Second):
		}
		if len(seed_nodes) == 0 {
			// No seeds configured: P2P_Init already logged a warning
			// explaining how to add them. Idle instead of panicking on
			// a modulo-by-zero or spamming the log every 2 seconds.
			continue
		}
		r, err := rand.Int(rand.Reader, big.NewInt(10240))
		if err != nil {
			continue
		}
		endpoint := seed_nodes[r.Int64()%int64(len(seed_nodes))]
		if endpoint != "" {
			//connect_with_endpoint(endpoint, sync_node)
			connect_with_endpoint(endpoint, true) // seed nodes always have sync mode
		}
	}
}

// keep building connections to network, we are talking outgoing connections
func maintain_connection_to_peers() {

	Min_Peers := int64(13) // we need to expose this to be modifieable at runtime without taking daemon offline
	// check how many connections are active
	if _, ok := globals.Arguments["--min-peers"]; ok && globals.Arguments["--min-peers"] != nil { // user specified a limit, use it if possible
		i, err := strconv.ParseInt(globals.Arguments["--min-peers"].(string), 10, 64)
		if err != nil {
			logger.Warnf("Error Parsing --max-peers err %s", err)
		} else {
			if i <= 1 {
				logger.Warnf("--min-peers should be positive and more than 1")
			} else {
				Min_Peers = i
			}
		}
		logger.Infof("Min outgoing peers limit %d", Min_Peers)
	}

	for {
		select {
		case <-Exit_Event:
			return
		case <-time.After(1000 * time.Millisecond):
		}

		// check number of connections, if limit is reached, trigger new connections if we have peers
		// if we have more do nothing
		_, out := Peer_Direction_Count()
		if out >= uint64(Min_Peers) { // we already have required number of peers, donot connect to more peers
			continue
		}

		peer := find_peer_to_connect(1)
		if peer != nil {
			go connect_with_endpoint(peer.Address, false)
		}
	}
}

func P2P_Server_v2() {

	// Tor-only / I2P-only mode: do not open an inbound clearnet P2P
	// listener. Listening would expose this node's real IP address
	// to anyone who connects (or scans), defeating the point of
	// routing outbound connections through Tor/I2P. The node is
	// outbound-only in this mode; P2P_Port stays 0 so the handshake
	// advertises no dialable port and peers do not add this node to
	// their peer lists as a clearnet endpoint. (Serving peers over
	// a Tor onion service / I2P destination is not implemented.)
	only_mode := globals.Transport != nil && globals.Transport.Only
	if only_mode && !globals.Transport.HasTunnel() {
		P2P_Port = 0
		logger.Infof("Inbound P2P listener disabled: %s. This node makes outbound connections only and does not expose a clearnet listening port.", transport_description())
		return
	}

	default_address := "0.0.0.0:" + fmt.Sprintf("%d", config.Mainnet.P2P_Default_Port)
	P2P_Port = config.Mainnet.P2P_Default_Port
	if !globals.IsMainnet() {
		default_address = "0.0.0.0:" + fmt.Sprintf("%d", config.Testnet.P2P_Default_Port)
		P2P_Port = config.Testnet.P2P_Default_Port
	}

	if _, ok := globals.Arguments["--p2p-bind"]; ok && globals.Arguments["--p2p-bind"] != nil {
		addr, err := net.ResolveTCPAddr("tcp", globals.Arguments["--p2p-bind"].(string))
		if err != nil {
			logger.Warnf("--p2p-bind address is invalid, err = %s", err)
		} else {
			if addr.Port == 0 {
				logger.Infof("P2P server is disabled, No ports will be opened for P2P activity")
				return
			} else {
				default_address = addr.String()
				P2P_Port = addr.Port
			}
		}
	}

	tlsconfig := &tls.Config{Certificates: []tls.Certificate{generate_random_tls_cert()}}

	// DVPN: also listen inside the WireGuard tunnel so DVPN peers can
	// reach this node at its tunnel IP. In Tor/I2P-only mode this is
	// the ONLY listener (no clearnet exposure); otherwise it runs
	// alongside the clearnet listener.
	if globals.Transport != nil && globals.Transport.HasTunnel() {
		tl, taddr, err := globals.Transport.TunnelListen(P2P_Port)
		if err != nil {
			logger.Errorf("Could not listen inside DVPN tunnel: %s", err)
		} else {
			logger.Infof("P2P will listen inside DVPN tunnel on %s", taddr)
			go serve_p2p_listener(tl, tlsconfig)
		}
		if only_mode {
			logger.Infof("Clearnet P2P listener disabled (%s); inbound connections accepted only inside the DVPN tunnel.", transport_description())
			return
		}
	}

	logger.Infof("P2P  will listen on %s", default_address)
	//l, err := tls.Listen("tcp", default_address, tlsconfig) // listen as TLS server

	// listen to incoming tcp connections tls style
	l, err := net.Listen("tcp", default_address)  // listen as simple TCP server
	if err != nil {
		logger.Fatalf("Could not listen on %s, err %s", default_address, err)
	}
	serve_p2p_listener(l, tlsconfig)
}

// serve_p2p_listener accepts P2P connections on l (clearnet or inside
// the DVPN tunnel) until shutdown.
func serve_p2p_listener(l net.Listener, tlsconfig *tls.Config) {
	defer l.Close()
	go func() { <-Exit_Event; l.Close() }()
	for {
		conn, err := l.Accept() //accept connections using Listener.Accept()
		if err != nil {
			select {
			case <-Exit_Event:
				return
			default:
			}
			logger.Warnf("Err while accepting incoming connection errr %s", err)
			continue
		}
		raddr, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			// e.g. a connection accepted inside the DVPN tunnel
			raddr = &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: P2P_Port}
			if host, port, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
				if ip := net.ParseIP(host); ip != nil {
					raddr.IP = ip
				}
				if p, err := strconv.Atoi(port); err == nil {
					raddr.Port = p
				}
			}
		}

		//if incoming IP is banned, disconnect now
		if IsAddressInBanList(raddr.IP.String()) {
			rlog.Tracef(1, "Incoming IP %s is banned, disconnecting now", raddr.IP.String())
			conn.Close()
		} else {

			if tcpc, ok := conn.(*net.TCPConn); ok {
				tcpc.SetKeepAlive(true)
				tcpc.SetKeepAlivePeriod(8 * time.Second)
				tcpc.SetLinger(0) // discard any pending data
			}

	tlsconn := tls.Server(conn,tlsconfig)
	go Handle_Connection(tlsconn, raddr, true, false) // handle connection in a different go routine
	

	//go Handle_Connection(conn, raddr, true, false) // handle connection in a different go routine
		}
	}
}

// shutdown the p2p component
func P2P_Shutdown() {
	close(Exit_Event) // send signal to all connections to exit
	save_peer_list()  // save peer list
	save_ban_list()   // save ban list

	// TODO we  must wait for connections to kill themselves
	time.Sleep(1 * time.Second)
	logger.Infof("P2P Shutdown")
	atomic.AddUint32(&globals.Subsystem_Active, ^uint32(0)) // this decrement 1 fom subsystem

}

// generate default tls cert to encrypt everything
// NOTE: this does NOT protect from individual active man-in-the-middle attacks
func generate_random_tls_cert() tls.Certificate {

	/* RSA can do only 500 exchange per second, we need to be faster
	     * reference https://github.com/golang/go/issues/20058
	    key, err := rsa.GenerateKey(rand.Reader, 512) // current using minimum size
	if err != nil {
	    log.Fatal("Private key cannot be created.", err.Error())
	}

	// Generate a pem block with the private key
	keyPem := pem.EncodeToMemory(&pem.Block{
	    Type:  "RSA PRIVATE KEY",
	    Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	*/
	// EC256 does roughly 20000 exchanges per second
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		log.Fatalf("Unable to marshal ECDSA private key: %v", err)
	}
	// Generate a pem block with the private key
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b})

	tml := x509.Certificate{
		SerialNumber: big.NewInt((int64(GetPeerID()) ^ int64(time.Now().UnixNano())) & (1<<63 - 1) | 1), // Anonymcoin fix: serial must be positive

		// TODO do we need to add more parameters to make our certificate more authentic
		// and thwart traffic identification as a mass scale
		/*
		   // you can add any attr that you need
		   NotBefore:    time.Now(),
		   NotAfter:     time.Now().AddDate(5, 0, 0),
		   // you have to generate a different serial number each execution

		   Subject: pkix.Name{
		       CommonName:   "New Name",
		       Organization: []string{"New Org."},
		   },
		   BasicConstraintsValid: true,   // even basic constraints are not required
		*/
	}
	cert, err := x509.CreateCertificate(rand.Reader, &tml, &tml, &key.PublicKey, key)
	if err != nil {
		log.Fatal("Certificate cannot be created.", err.Error())
	}

	// Generate a pem block with the certificate
	certPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	tlsCert, err := tls.X509KeyPair(certPem, keyPem)
	if err != nil {
		log.Fatal("Cannot be loaded the certificate.", err.Error())
	}
	return tlsCert
}
