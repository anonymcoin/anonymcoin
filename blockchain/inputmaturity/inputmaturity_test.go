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

package inputmaturity

import "testing"

import "github.com/deroproject/derosuite/config"

// this file implements the logic to detect whether an input is mature or still locked
// This function is crucial as any bugs can have catastrophic effects
// this function is used both by the core blockchain and wallet
// TODO we need to check the edge cases
// Yellow->green lock: miner outputs mature at input height +
// config.MINER_TX_AMOUNT_UNLOCK (10 blocks, ~120s at 12s blocks) and normal
// outputs at input height + config.NORMAL_TX_AMOUNT_UNLOCK (3 blocks, ~36s).
// An early spend (one block before) must be rejected; at the unlock height
// the output must be spendable. Heights below are written out explicitly so a
// config change that is not matched here fails loudly instead of silently
// moving the lock.
func Test_Input_Maturity(t *testing.T) {
	if config.MINER_TX_AMOUNT_UNLOCK != 10 {
		t.Fatalf("MINER_TX_AMOUNT_UNLOCK = %d, want 10", config.MINER_TX_AMOUNT_UNLOCK)
	}
	if config.NORMAL_TX_AMOUNT_UNLOCK != 3 {
		t.Fatalf("NORMAL_TX_AMOUNT_UNLOCK = %d, want 3", config.NORMAL_TX_AMOUNT_UNLOCK)
	}

	tests := []struct {
		name                 string
		current_chain_height uint64
		input_block_height   uint64
		locked_to_height     uint64
		sigtype              uint64
		expected             bool
	}{
		{
			name:                 "current height before input height",
			current_chain_height: 0,
			input_block_height:   1,
			locked_to_height:     0,
			sigtype:              0,
			expected:             false,
		},
		// Miner output at height 100: yellow (locked) up to 109, green at 110.
		{
			name:                 "miner at its own height is locked",
			current_chain_height: 100,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              0,
			expected:             false,
		},
		{
			name:                 "miner early spend at height+9 rejected",
			current_chain_height: 109,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              0,
			expected:             false,
		},
		{
			name:                 "miner spendable at height+10",
			current_chain_height: 110,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              0,
			expected:             true,
		},
		{
			name:                 "miner still spendable after height+10",
			current_chain_height: 111,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              0,
			expected:             true,
		},
		// Genesis miner output (height 0) follows the same +10 rule, and a
		// stored unlock height must not shorten or lengthen the miner lock.
		{
			name:                 "genesis miner locked at height 9",
			current_chain_height: 9,
			input_block_height:   0,
			locked_to_height:     0,
			sigtype:              0,
			expected:             false,
		},
		{
			name:                 "genesis miner spendable at height 10",
			current_chain_height: 10,
			input_block_height:   0,
			locked_to_height:     60, // legacy stored value must be ignored for miner outputs
			sigtype:              0,
			expected:             true,
		},
		// Normal output at height 100 with no explicit lock: yellow up to
		// 102, green at 103.
		{
			name:                 "normal at its own height is locked",
			current_chain_height: 100,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              1,
			expected:             false,
		},
		{
			name:                 "normal early spend at height+2 rejected",
			current_chain_height: 102,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              1,
			expected:             false,
		},
		{
			name:                 "normal spendable at height+3",
			current_chain_height: 103,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              1,
			expected:             true,
		},
		{
			name:                 "normal still spendable after height+3",
			current_chain_height: 104,
			input_block_height:   100,
			locked_to_height:     0,
			sigtype:              2,
			expected:             true,
		},

		// Explicit height-based lock on a normal output still wins over +3.
		{
			name:                 "locked_to_height reached",
			current_chain_height: config.CRYPTONOTE_MAX_BLOCK_NUMBER - 1,
			input_block_height:   0,
			locked_to_height:     config.CRYPTONOTE_MAX_BLOCK_NUMBER - 1,
			sigtype:              1,
			expected:             true,
		},
		{
			name:                 "locked_to_height not yet reached",
			current_chain_height: config.CRYPTONOTE_MAX_BLOCK_NUMBER - 2,
			input_block_height:   0,
			locked_to_height:     config.CRYPTONOTE_MAX_BLOCK_NUMBER - 1,
			sigtype:              1,
			expected:             false,
		},

		// Time-based lock.
		{
			name:                 "locked_to_time false",
			current_chain_height: config.CRYPTONOTE_MAX_BLOCK_NUMBER,
			input_block_height:   0,
			locked_to_height:     15174219710,
			sigtype:              1,
			expected:             false,
		},
		{
			name:                 "locked_to_time true",
			current_chain_height: config.CRYPTONOTE_MAX_BLOCK_NUMBER,
			input_block_height:   0,
			locked_to_height:     1517421971,
			sigtype:              1,
			expected:             true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := Is_Input_Mature(test.current_chain_height, test.input_block_height, test.locked_to_height, test.sigtype)
			if actual != test.expected {
				t.Fatalf("Is_Input_Mature(current=%d input=%d locked_to=%d sigtype=%d) = %v, want %v",
					test.current_chain_height, test.input_block_height, test.locked_to_height, test.sigtype, actual, test.expected)
			}
		})
	}
}
