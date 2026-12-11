package core

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

func TestBaseFeeTreasurySignedAliasTable(t *testing.T) {
	type aliasCase struct {
		name     string
		alias    func(sender, recipient, coinbase common.Address) common.Address
		selfSend bool
	}
	cases := []aliasCase{
		{name: "treasury-sender", alias: func(sender, _, _ common.Address) common.Address { return sender }},
		{name: "treasury-recipient", alias: func(_, recipient, _ common.Address) common.Address { return recipient }},
		{name: "treasury-coinbase", alias: func(_, _, coinbase common.Address) common.Address { return coinbase }},
		{name: "sender-recipient-treasury-selfsend", alias: func(sender, _, _ common.Address) common.Address { return sender }, selfSend: true},
		{name: "treasury-sender-coinbase", alias: func(sender, _, _ common.Address) common.Address { return sender }},
	}

	for i, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			key, err := crypto.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			sender := crypto.PubkeyToAddress(key.PublicKey)
			recipient := common.HexToAddress("0x" + big.NewInt(int64(0x5100+i*10+1)).Text(16))
			coinbase := common.HexToAddress("0x" + big.NewInt(int64(0x5100+i*10+2)).Text(16))
			if tc.selfSend {
				recipient = sender
			}
			if tc.name == "treasury-sender-coinbase" {
				coinbase = sender
			}
			treasury := tc.alias(sender, recipient, coinbase)

			for _, phase := range []struct {
				name       string
				activation uint64
				active     bool
			}{
				{name: "before", activation: 100, active: false},
				{name: "at", activation: 11, active: true},
				{name: "after", activation: 1, active: true},
			} {
				phase := phase
				t.Run(phase.name, func(t *testing.T) {
					cfg := *params.TestChainConfig
					cfg.ChainID = big.NewInt(20261024)
					cfg.LondonBlock = big.NewInt(0)
					cfg.BaseFeeTreasuryTime = &phase.activation
					cfg.BaseFeeTreasury = treasury

					initial := make(map[common.Address]*big.Int)
					setInitial := func(addr common.Address, amount *big.Int) {
						if _, exists := initial[addr]; !exists {
							initial[addr] = new(big.Int).Set(amount)
						}
					}
					setInitial(sender, new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18)))
					setInitial(recipient, big.NewInt(100))
					setInitial(coinbase, big.NewInt(200))
					alloc := make(types.GenesisAlloc)
					for addr, balance := range initial {
						alloc[addr] = types.Account{Balance: new(big.Int).Set(balance)}
					}
					genesis := &Genesis{
						Config: &cfg, Timestamp: 1, GasLimit: 12_000_000,
						Difficulty: big.NewInt(1), BaseFee: big.NewInt(7), Alloc: alloc,
					}

					const value uint64 = 17
					const tip uint64 = 3
					genDB, blocks, receipts := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(_ int, b *BlockGen) {
						b.SetCoinbase(coinbase)
						to := recipient
						tx, err := types.SignTx(types.NewTransaction(0, to, new(big.Int).SetUint64(value), 1_000_000, new(big.Int).Add(b.BaseFee(), new(big.Int).SetUint64(tip)), nil), b.Signer(), key)
						if err != nil {
							panic(err)
						}
						b.AddTx(tx)
					})
					if genDB == nil || len(blocks) != 1 || len(receipts) != 1 || len(receipts[0]) != 1 {
						t.Fatalf("GenerateChain returned blocks=%d receipt groups=%d", len(blocks), len(receipts))
					}
					block, receipt := blocks[0], receipts[0][0]
					if phase.name == "at" && block.Time() != phase.activation {
						t.Fatalf("boundary block timestamp=%d want activation=%d", block.Time(), phase.activation)
					}
					if phase.name == "before" && block.Time() >= phase.activation {
						t.Fatal("before fixture is not before activation")
					}
					if phase.name == "after" && block.Time() <= phase.activation {
						t.Fatal("after fixture is not after activation")
					}
					if receipt.GasUsed == 0 || receipt.GasUsed != block.GasUsed() {
						t.Fatalf("receipt gasUsed=%d block gasUsed=%d", receipt.GasUsed, block.GasUsed())
					}

					db := rawdb.NewMemoryDatabase()
					bc, err := NewBlockChain(db, genesis, ethash.NewFaker(), nil)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { bc.Stop(); db.Close() })
					if _, err := bc.InsertChain(blocks); err != nil {
						t.Fatalf("InsertChain: %v", err)
					}
					if got := bc.CurrentBlock(); got == nil || got.Root != block.Root() {
						if got == nil {
							t.Fatalf("imported chain has no current block")
						}
						t.Fatalf("imported state root=%v want generated root=%v", got.Root, block.Root())
					}
					state, err := bc.StateAt(block.Root(), block.Number(), block.Time())
					if err != nil {
						t.Fatal(err)
					}

					expected := make(map[common.Address]*big.Int)
					for addr, balance := range initial {
						expected[addr] = new(big.Int).Set(balance)
					}
					gasUsed := new(big.Int).SetUint64(receipt.GasUsed)
					gasPrice := new(big.Int).Add(block.BaseFee(), new(big.Int).SetUint64(tip))
					gasCharge := new(big.Int).Mul(gasPrice, gasUsed)
					adjust := func(addr common.Address, delta *big.Int) {
						if _, exists := expected[addr]; !exists {
							expected[addr] = new(big.Int)
						}
						expected[addr].Add(expected[addr], delta)
					}
					adjust(sender, new(big.Int).Neg(gasCharge))
					adjust(sender, new(big.Int).Neg(new(big.Int).SetUint64(value)))
					adjust(recipient, new(big.Int).SetUint64(value))
					adjust(coinbase, new(big.Int).Mul(new(big.Int).SetUint64(tip), gasUsed))
					adjust(coinbase, ethash.ConstantinopleBlockReward.ToBig())
					if phase.active {
						adjust(treasury, new(big.Int).Mul(block.BaseFee(), gasUsed))
					}
					for addr, want := range expected {
						if got := state.GetBalance(addr).ToBig(); got.Cmp(want) != 0 {
							t.Errorf("balance[%s]=%v want %v (basefee=%v gas=%d txprice=%v txtip=%v)", addr, got, want, block.BaseFee(), receipt.GasUsed, block.Transactions()[0].GasPrice(), block.Transactions()[0].GasTipCap())
						}
					}
				})
			}
		})
	}
}
