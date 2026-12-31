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

package config

import "github.com/satori/go.uuid"
import "github.com/deroproject/derosuite/crypto"

// all global configuration variables are picked from here

// though testing hash complete successfully with 3 secs block time, however
// consider homeusers/developing countries we will be targetting  9 secs
// later hardforks can make it lower by 1 sec, say every 6 months or so, until the system reaches 3 secs
// by that time, networking,space requirements  and cryptonote tx processing requiremtn will probably outgrow homeusers
// since most mining nodes will be running in datacenter, 3 secs  blocks c
const BLOCK_TIME = uint64(1)
const BLOCK_TIME_hf4 = uint64(1) // Anonymcoin AstroBWT era: 1s blocks

// we are ignoring leap seconds from calculations

// coin emiision related settings
// Anonymcoin (COIN) hard cap: 10,000,000 COIN. Atomic unit is 10^12 per COIN,
// so the cap in atomic units is 10^7 * 10^12 = 10^19 (fits in uint64).
const COIN_MONEY_SUPPLY = uint64(10000000000000000000) // 10,000,000 COIN hard cap
const COIN_ATOMIC_UNITS = uint64(1000000000000)        // 10^12 atomic units per COIN
const GENESIS_REWARD_ATOMIC = uint64(35184372088831)   // genesis tx output (35.184372088831 COIN), counted toward the cap
const COIN_EMISSION_SPEED_FACTOR = uint64(20)

// Feeder kept proportional to block time: 120 * 1 / 27 = 4.44, truncated to 4.
// NOTE: no code currently reads this constant (nor COIN_EMISSION_SPEED_FACTOR);
// the live emission pace is set by EmissionWindowBlocks/InitialBlockReward in
// emission/emission.go.
const COIN_DIFFICULTY_TARGET = uint64(4)            // seconds feeder to emission formula (adjusted for 1s blocks)
const COIN_FINAL_SUBSIDY_PER_MINUTE = uint64(0)     // Anonymcoin has no tail emission; reward reaches 0 at the cap
const CRYPTONOTE_REWARD_BLOCKS_WINDOW = uint64(100) // last 100 blocks are used to create

const MINER_TX_AMOUNT_UNLOCK = uint64(10) // miner tx matures after 10 blocks (~10s at 1s blocks; yellow lock)
const NORMAL_TX_AMOUNT_UNLOCK = uint64(3) // normal transfers mature after 3 blocks (~3s at 1s blocks; yellow lock)

// these are used to configure mainnet hard fork
const HARDFORK_1_END = int64(1)

// const HARDFORK_1_TOTAL_SUPPLY = uint64(2000000000000000000 ) // this is used to mark total supply
// till 95532 (includind)  4739519967524007940
// 95543   4739807553788105597
// 95549   4739964392976757069
// 95550   4739990536584241377
const MAINNET_HARDFORK_1_TOTAL_SUPPLY = GENESIS_REWARD_ATOMIC // Anonymcoin fresh chain: no imported supply, only genesis output

const TESTNET_HARDFORK_1_TOTAL_SUPPLY = GENESIS_REWARD_ATOMIC

// this is used to find whether output is locked to height or time
// see input maturity to find how it works
// if locked is less than this, then it is considered locked to height else epoch
const CRYPTONOTE_MAX_BLOCK_NUMBER = uint64(500000000)

const MAX_CHAIN_HEIGHT = uint64(2147483648) // 2^31

// this is also the minimum block size
// no longer used for emission as our block sizes are now fixed
const CRYPTONOTE_BLOCK_GRANTED_FULL_REWARD_ZONE = uint64(300000) // after this block size , reward calculated differently

// max block deviation of 1 second is allowed for 1s blocks
const CRYPTONOTE_FUTURE_TIME_LIMIT = 1

// 1.25 MB block every 1 sec is equal to roughly 75 TX per second
// if we consider side blocks, TPS increase to > 100 TPS
// we can easily improve TPS by changing few parameters in this file
// the resources compute/network may not be easy for the developing countries
// we need to trade of TPS  as per community
const CRYPTONOTE_MAX_BLOCK_SIZE = uint64((1 * 1024 * 1024) + (256 * 1024)) // max block size limit

const CRYPTONOTE_MAX_TX_SIZE = 300 * 1024 // max size

const MAX_VOUT = 8   // max payees, 6, 7 is change,   8th will be rejected
const MIN_MIXIN = 5  //  >= 5 ,   4 mixin will be rejected
const MAX_MIXIN = 14 // <= 13,   14th will rejected

// ATLANTIS FEE calculation constants are here
const FEE_PER_KB = uint64(1000000000) // .001 dero per kb

const MAINNET_BOOTSTRAP_DIFFICULTY = uint64(100 * BLOCK_TIME_hf4)     // 100 at 1s blocks
const MAINNET_BOOTSTRAP_DIFFICULTY_hf4 = uint64(100 * BLOCK_TIME_hf4) // 100 at 1s blocks
const MAINNET_MINIMUM_DIFFICULTY = uint64(10 * BLOCK_TIME_hf4)        // 10 at 1s blocks

// testnet bootstraps at 1 MH
// const  TESTNET_BOOTSTRAP_DIFFICULTY = uint64(1000*1000*BLOCK_TIME)
const TESTNET_BOOTSTRAP_DIFFICULTY = uint64(10 * BLOCK_TIME_hf4) // 10 at 1s blocks
const TESTNET_MINIMUM_DIFFICULTY = uint64(1 * BLOCK_TIME_hf4)    // 1 at 1s blocks

// HF5_HEIGHT removed: Anonymcoin starts directly at the AstroBWT version (4) with no later emission-kill fork.

// this single parameter controls lots of various parameters
// within the consensus, it should never go below 7
// if changed responsibly, we can have one second  or lower blocks (ignoring chain bloat/size issues)
// gives immense scalability,
// increasing this means, you need to change  maturity limits also
const STABLE_LIMIT = int64(8)

// we can have number of chains running for testing reasons
type CHAIN_CONFIG struct {
	Name                             string
	Network_ID                       uuid.UUID // network ID
	Public_Address_Prefix            uint64
	Public_Address_Prefix_Integrated uint64

	P2P_Default_Port        int
	RPC_Default_Port        int
	Wallet_RPC_Default_Port int

	Genesis_Nonce uint32

	Genesis_Block_Hash crypto.Hash

	Genesis_Tx string
}

var Mainnet = CHAIN_CONFIG{Name: "mainnet", // Anonymcoin mainnet (Iury Lee 2026)
	Network_ID:                       uuid.FromBytesOrNil([]byte{0x61, 0x6e, 0x6f, 0x6e, 0x79, 0x6d, 0x63, 0x6f, 0x69, 0x6e, 0x20, 0x32, 0x30, 0x32, 0x36, 0x01}), // "anonymcoin 2026\x01" - distinct from Dero
	Public_Address_Prefix:            0xa110c,
	Public_Address_Prefix_Integrated: 0x8110c,
	P2P_Default_Port:                 31202,
	RPC_Default_Port:                 31206,
	Wallet_RPC_Default_Port:          31209,
	Genesis_Nonce:                    20260214,

	// Genesis wallet (Iury Lee): QXKaoKCfdFHbgVzdHHdgx6cBDBfJssDUeHtYbRFUBQHYaFCvVpA7ewVit5iQjDEZK79vaJyq9swXsTgPdtJeE4kK2wy61KjxHn
	Genesis_Block_Hash: crypto.HashHexToHash("d11a9d63e5c21b357461b1c9eae1742b9119a90802b1655560833dfd3120eabd"),

	Genesis_Tx: "" +
		"03" + // version (Anonymcoin tx v3)
		"3c" + // unlock time
		"01" + // vin length
		"ff" + // vin #1
		"00" + // height gen input
		"01" + // vout length
		"ffffffffffff07" + // output #1 amount (GENESIS_REWARD_ATOMIC = 35184372088831)
		"02" + // output 1 type
		"733bc0d1422a96e3fce511eb0ab0532c76d680f758ee999b4a27f704a4fcb427" + // output #1 key (to genesis wallet above)
		"21" + // extra length in bytes
		"01" + // extra pubkey tag
		"79263fc1f7a9eae257dc3bfb08a1bf3c31c6c6c51b9745ca937483de6df6ebee" + // tx pubkey
		"00", // RCT signature none
}

var Testnet = CHAIN_CONFIG{Name: "testnet", // Anonymcoin testnet
	Network_ID:                       uuid.FromBytesOrNil([]byte{0x61, 0x6e, 0x6f, 0x6e, 0x79, 0x6d, 0x63, 0x6f, 0x69, 0x6e, 0x20, 0x32, 0x30, 0x32, 0x36, 0x02}),
	Public_Address_Prefix:            0xa110d,
	Public_Address_Prefix_Integrated: 0x8110d,
	P2P_Default_Port:                 31303,
	RPC_Default_Port:                 31306,
	Wallet_RPC_Default_Port:          31309,
	Genesis_Nonce:                    20260215,

	// Genesis wallet (Iury Lee, testnet): Qh2G2jaF8ddVmj8kY3Sx5i3g89bAk8Qdq9ViHC8YXVbPjnXuwsZ7VnvawnVcJWeEFmGSFzUPZbnP4jARAKaLbxWm9FfobzWitH
	Genesis_Block_Hash: crypto.HashHexToHash("385b579d60a0779f7ec041022c1b5a62b42a520a963af1de6a44c1a952e62867"),

	Genesis_Tx: "" +
		"03" + // version (Anonymcoin tx v3)
		"3c" + // unlock time
		"01" + // vin length
		"ff" + // vin #1
		"00" + // height gen input
		"01" + // vout length
		"ffffffffffff07" + // output #1 amount (GENESIS_REWARD_ATOMIC = 35184372088831)
		"02" + // output 1 type
		"e2bdf58a98bb7bf73d3afe8ebe350791fb4ee77a04e5f7c09b6baca2396e3722" + // output #1 key (to testnet genesis wallet above)
		"21" + // extra length in bytes
		"01" + // extra pubkey tag
		"688f80bcc6cc7de3e03d457b93eac4c49914ab9673a2d03703b9e8dbf41005ba" + // tx pubkey
		"00", // RCT signature none

}

// the constants can be found in cryptonote_config.h
// these are still here for previous emission functions, they are not used directly for atlantis
const DYNAMIC_FEE_PER_KB_BASE_FEE_V5 = uint64((2000000000 * 60000) / 300000)
const DYNAMIC_FEE_PER_KB_BASE_BLOCK_REWARD = uint64(1000000000000) // 1 * pow(10,12)

// mainnet has a remote daemon node, which can be used be default, if user provides a  --remote flag
const REMOTE_DAEMON = "" // Anonymcoin has no default remote daemon (Dero remote daemon removed)
