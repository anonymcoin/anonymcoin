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

package main

import "fmt"
import "time"
import "sync"
import "runtime"
import "math/big"
import "crypto/rand"
import "sync/atomic"
import "encoding/binary"

import "github.com/deroproject/derosuite/p2p"
import "github.com/deroproject/derosuite/block"
import "github.com/deroproject/derosuite/crypto"
import "github.com/deroproject/derosuite/globals"
import "github.com/deroproject/derosuite/address"
import "github.com/deroproject/derosuite/blockchain"
import "github.com/deroproject/derosuite/astrobwt"

// counter tracks the total number of hashes computed by the current
// mining run. It is only accessed with sync/atomic.
var counter uint64

const (
	// How long workers hash one block template before a fresh template
	// is requested from the chain (new tips, timestamp and mempool
	// transactions). Block time is far longer than this, so 1s keeps
	// templates fresh without rebuilding them several times a second.
	templateRefreshInterval = 1 * time.Second

	// Interval between hashrate log lines while mining.
	hashrateLogInterval = 30 * time.Second
)

// Miner state. Guarded by miningMu so that start/stop from the command
// line flags, the interactive commands and the prompt updater cannot
// race or double-start the miner.
var (
	miningMu          sync.Mutex
	miningRunning     bool
	miningStopping    bool
	miningStopCh      chan struct{} // closed to ask the current run to stop
	miningDoneCh      chan struct{} // closed when the current run has exited
	miningAddress     string
	miningThreadCount int
)

// defaultMiningThreads is used when a mining address is given without an
// explicit thread count: all CPUs but one (leaving a core for the node),
// at least 1.
func defaultMiningThreads() int {
	threads := runtime.NumCPU() - 1
	if threads < 1 {
		threads = 1
	}
	return threads
}

func isMining() bool {
	miningMu.Lock()
	defer miningMu.Unlock()
	return miningRunning
}

// miningInfo reports the current mining state for status messages.
func miningInfo() (running bool, addr string, threads int) {
	miningMu.Lock()
	defer miningMu.Unlock()
	return miningRunning, miningAddress, miningThreadCount
}

// startMining starts mining to addr with the given number of threads.
// It returns false without starting anything if mining is already
// running (or still stopping), so callers can never double-start it.
// The running flag is set synchronously, before the goroutine launches.
func startMining(chain *blockchain.Blockchain, addr *address.Address, threads int) bool {
	if chain == nil || addr == nil || threads < 1 {
		return false
	}

	miningMu.Lock()
	if miningRunning {
		miningMu.Unlock()
		return false
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	miningRunning = true
	miningStopping = false
	miningStopCh = stopCh
	miningDoneCh = doneCh
	miningAddress = addr.String()
	miningThreadCount = threads
	miningMu.Unlock()

	atomic.StoreUint64(&counter, 0)

	ourHeight := chain.Get_Height()
	globals.Logger.Infof("Mining started: address %s, %d thread(s), local height %d. Use stop_mining to stop.", addr.String(), threads, ourHeight)

	// Mine immediately on the local tip even if we are not synced yet:
	// waiting for peers would make solo bootstrap from genesis
	// impossible. If peers are ahead, say so, because blocks mined on a
	// stale tip may be orphaned once the node catches up.
	if bestHeight, _ := p2p.Best_Peer_Height(); bestHeight > ourHeight {
		globals.Logger.Warnf("Mining on local tip while syncing: local height %d, best peer height %d. Mined blocks may be orphaned until the node is synced.", ourHeight, bestHeight)
	} else if p2p.Peer_Count() == 0 {
		globals.Logger.Infof("No peers connected yet; mining anyway on the local chain (solo/bootstrap mode).")
	}

	go runMiner(chain, addr, threads, stopCh, doneCh)
	return true
}

// stopMining stops the current mining run and waits until its goroutines
// have actually exited, so mining can be restarted immediately after it
// returns. It returns false if mining was not running.
func stopMining() bool {
	miningMu.Lock()
	if !miningRunning || miningStopping {
		miningMu.Unlock()
		return false
	}
	miningStopping = true
	close(miningStopCh)
	doneCh := miningDoneCh
	miningMu.Unlock()

	<-doneCh // workers check the stop channel every few hashes

	miningMu.Lock()
	miningRunning = false
	miningStopping = false
	miningStopCh = nil
	miningDoneCh = nil
	miningAddress = ""
	miningThreadCount = 0
	miningMu.Unlock()

	globals.Logger.Infof("Mining stopped")
	return true
}

// runMiner repeatedly requests a block template from the chain and hashes
// it with the configured number of worker goroutines until stopped.
func runMiner(chain *blockchain.Blockchain, addr *address.Address, threads int, stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)

	lastHashrateLog := time.Now()
	lastHashrateCounter := atomic.LoadUint64(&counter)
	var lastDifficulty *big.Int

	for {
		select {
		case <-stopCh:
			return
		default:
		}

		// The chain sets MINING_BLOCK while it is adding a block; wait
		// for it to finish instead of building a template on a tip that
		// is about to change.
		if chain.MINING_BLOCK {
			select {
			case <-stopCh:
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}

		cbl, bl := chain.Create_new_miner_block(*addr)
		if cbl == nil || cbl.Bl == nil {
			globals.Logger.Warnf("Mining: could not create block template, retrying")
			select {
			case <-stopCh:
				return
			case <-time.After(1 * time.Second):
			}
			continue
		}

		difficulty := chain.Get_Difficulty_At_Tips(nil, bl.Tips)
		if difficulty == nil || difficulty.Sign() <= 0 {
			globals.Logger.Warnf("Mining: invalid difficulty for new template, retrying")
			select {
			case <-stopCh:
				return
			case <-time.After(1 * time.Second):
			}
			continue
		}
		lastDifficulty = difficulty

		// templateDone is set by the first worker that submits a block
		// (accepted or rejected) so the other workers stop hashing this
		// template immediately instead of running out the refresh slice.
		var templateDone uint32
		wg := sync.WaitGroup{}
		wg.Add(threads)
		for i := 0; i < threads; i++ {
			go generateValidPoW(chain, addr, cbl, difficulty, stopCh, &templateDone, &wg)
		}
		wg.Wait()

		if time.Since(lastHashrateLog) >= hashrateLogInterval {
			now := time.Now()
			current := atomic.LoadUint64(&counter)
			elapsed := now.Sub(lastHashrateLog).Seconds()
			hashrate := float64(current-lastHashrateCounter) / elapsed
			globals.Logger.Infof("Mining: %s (%d thread(s)), local height %d, difficulty %s", formatHashrate(hashrate), threads, chain.Get_Height(), lastDifficulty.String())
			lastHashrateLog = now
			lastHashrateCounter = current
		}
	}
}

func formatHashrate(hashrate float64) string {
	switch {
	case hashrate >= 1000000:
		return fmt.Sprintf("%.1f MH/s", hashrate/1000000)
	case hashrate >= 1000:
		return fmt.Sprintf("%.1f KH/s", hashrate/1000)
	default:
		return fmt.Sprintf("%.1f H/s", hashrate)
	}
}

// generateValidPoW hashes one block template until the template refresh
// interval expires, another worker submits a block for this template, or
// mining is stopped.
func generateValidPoW(chain *blockchain.Blockchain, addr *address.Address, cbl *block.Complete_Block, currentDifficulty *big.Int, stopCh <-chan struct{}, templateDone *uint32, wg *sync.WaitGroup) {
	defer wg.Done()

	// Each worker hashes its own copy of the block with its own random
	// extra nonce, set BEFORE the work buffer is built. Sharing one
	// block (and setting the extra nonce after GetBlockWork) made every
	// thread hash identical work and raced on the shared block fields.
	workerBlock := *cbl.Bl
	var extraNonce [32]byte
	if _, err := rand.Read(extraNonce[:]); err != nil {
		globals.Logger.Warnf("Mining: could not generate extra nonce: %s", err)
		return
	}
	workerBlock.SetExtraNonce(extraNonce[:])
	blockWork := workerBlock.GetBlockWork()
	nonceBuf := blockWork[39 : 39+4] // nonce counter inside the work buffer

	// Batch hash counter updates to avoid atomic contention between
	// threads on every single hash.
	var localHashes uint64
	defer func() { atomic.AddUint64(&counter, localHashes) }()

	deadline := time.Now().Add(templateRefreshInterval)
	var powHash crypto.Hash
	for i := uint32(0); ; i++ {
		if i&3 == 0 { // check stop/template/deadline every 4 hashes
			if atomic.LoadUint32(templateDone) != 0 {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			if time.Now().After(deadline) {
				return
			}
		}

		binary.BigEndian.PutUint32(nonceBuf, i)
		pow := astrobwt.POW_0alloc(blockWork) // Anonymcoin unified miner: AstroBWT only
		copy(powHash[:], pow[:])
		localHashes++
		if localHashes >= 32 {
			atomic.AddUint64(&counter, localHashes)
			localHashes = 0
		}

		if blockchain.CheckPowHashBig(powHash, currentDifficulty) {
			// Claim the template so sibling workers stop hashing it.
			if !atomic.CompareAndSwapUint32(templateDone, 0, 1) {
				return // another worker already submitted for this template
			}
			workerBlock.CopyNonceFromBlockWork(blockWork)
			workerCbl := &block.Complete_Block{Bl: &workerBlock, Txs: cbl.Txs}
			if err, ok := chain.Add_Complete_Block(workerCbl); ok {
				globals.Logger.Infof("Block found and accepted: height %d, hash %s, difficulty %s, reward address %s", chain.Get_Height(), workerBlock.GetHash(), currentDifficulty.String(), addr.String())
				if chain.P2P_Block_Relayer != nil {
					chain.P2P_Block_Relayer(workerCbl, 0) // broadcast block to network ASAP
				}
			} else {
				globals.Logger.Warnf("Block found but rejected by chain (hash %s, difficulty %s): %s. Requesting a fresh template.", workerBlock.GetHash(), currentDifficulty.String(), err)
			}
			return
		}
	}
}
