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

package blockchain

import "testing"

import "github.com/deroproject/derosuite/config"
import "github.com/deroproject/derosuite/crypto"
import "github.com/deroproject/derosuite/globals"

// Anonymcoin genesis (Iury Lee 2026): fresh genesis wallets, same reward.
// Mainnet genesis wallet: QXKaoKCfdFHbgVzdHHdgx6cBDBfJssDUeHtYbRFUBQHYaFCvVpA7ewVit5iQjDEZK79vaJyq9swXsTgPdtJeE4kK2wy61KjxHn
// Testnet genesis wallet: Qh2G2jaF8ddVmj8kY3Sx5i3g89bAk8Qdq9ViHC8YXVbPjnXuwsZ7VnvawnVcJWeEFmGSFzUPZbnP4jARAKaLbxWm9FfobzWitH
func Test_Genesis_block(t *testing.T) {
	previous := globals.Config
	defer func() { globals.Config = previous }()

	cases := []struct {
		cfg    config.CHAIN_CONFIG
		txHash string
	}{
		{config.Mainnet, "c048c3e3f1bd011c59959252749e5bf815e8cc3f8adbc7d0f02e98e989a57061"},
		{config.Testnet, "8152204f9e5602ad68e534bded40c1c56ffdcfa18d07656fcfb304814953bb4a"},
	}

	for _, c := range cases {
		globals.Config = c.cfg
		bl := Generate_Genesis_Block()

		if bl.GetHash() != c.cfg.Genesis_Block_Hash {
			t.Errorf("%s genesis block hash %s != config %s", c.cfg.Name, bl.GetHash(), c.cfg.Genesis_Block_Hash)
		}
		if bl.Major_Version != 4 || bl.Minor_Version != 4 || bl.Timestamp != 0 || bl.Nonce != c.cfg.Genesis_Nonce {
			t.Errorf("%s genesis header wrong: major=%d minor=%d ts=%d nonce=%d",
				c.cfg.Name, bl.Major_Version, bl.Minor_Version, bl.Timestamp, bl.Nonce)
		}
		if len(bl.Miner_TX.Vout) != 1 {
			t.Fatalf("%s genesis tx vout count %d != 1", c.cfg.Name, len(bl.Miner_TX.Vout))
		}
		if bl.Miner_TX.Vout[0].Amount != config.GENESIS_REWARD_ATOMIC {
			t.Errorf("%s genesis amount %d != GENESIS_REWARD_ATOMIC %d",
				c.cfg.Name, bl.Miner_TX.Vout[0].Amount, config.GENESIS_REWARD_ATOMIC)
		}
		if bl.Miner_TX.GetHash() != crypto.HashHexToHash(c.txHash) {
			t.Errorf("%s genesis tx hash %s != %s", c.cfg.Name, bl.Miner_TX.GetHash(), c.txHash)
		}
	}
}
