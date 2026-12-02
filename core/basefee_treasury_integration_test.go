package core

import (
	"crypto/ecdsa"

	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

var integrationTreasury = common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")

func TestBaseFeeTreasuryAmsterdamUsesPaidGasAndMatchesParallelImport(t *testing.T) {
	env := newBALTestEnv(nil)
	env.cfg.BaseFeeTreasuryTime = new(uint64)
	env.cfg.BaseFeeTreasury = integrationTreasury
	to := common.HexToAddress("0xc0ffee")
	engine := beacon.New(ethash.NewFaker())
	db, blocks, receipts := GenerateChainWithGenesis(env.gspec, engine, 1, func(_ int, g *BlockGen) {
		g.AddTx(env.tx(0, &to, big.NewInt(1000), txGasNewAccount, 0, nil))
	})
	defer db.Close()
	block := blocks[0]
	paid := receipts[0][0].GasUsed
	if paid == block.GasUsed() {
		t.Fatal("fixture must distinguish paid gas from block gas")
	}
	if block.AccessList() == nil {
		t.Fatal("fixture did not produce a block access list")
	}
	assertParallelEquiv(t, env.gspec, engine, block)
	account := assertPresent(t, block.AccessList(), integrationTreasury)
	want := new(big.Int).Mul(block.BaseFee(), new(big.Int).SetUint64(paid))
	if changes := account.BalanceChanges; len(changes) != 1 || changes[0].BlockAccessIndex != 2 || changes[0].PostBalance.ToBig().Cmp(want) != 0 {
		t.Fatalf("treasury changes: %+v; want %s at post-execution index", changes, want)
	}
}

func treasuryIntegrationConfig(activation uint64, treasury common.Address) *params.ChainConfig {
	cfg := *params.TestChainConfig
	cfg.ChainID = big.NewInt(20261024)
	cfg.LondonBlock = big.NewInt(0)
	cfg.BaseFeeTreasuryTime = &activation
	cfg.BaseFeeTreasury = treasury
	return &cfg
}

func treasuryIntegrationGenesis(t *testing.T, cfg *params.ChainConfig, sender, recipient, coinbase, refundContract, revertContract common.Address) *Genesis {
	t.Helper()
	return &Genesis{
		Config:     cfg,
		Timestamp:  1,
		GasLimit:   12_000_000,
		Difficulty: big.NewInt(1),
		BaseFee:    big.NewInt(7),
		Alloc: types.GenesisAlloc{
			sender:         {Balance: new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))},
			recipient:      {Balance: big.NewInt(11)},
			coinbase:       {Balance: big.NewInt(13)},
			refundContract: {Code: common.FromHex("0x60016000556000600055")},
			revertContract: {Code: common.FromHex("0x60006000fd")},
		},
	}
}

func signedLegacyTx(t *testing.T, key *ecdsa.PrivateKey, signer types.Signer, nonce uint64, to common.Address, value, gasPrice *big.Int, data []byte) *types.Transaction {
	t.Helper()
	tx, err := types.SignTx(types.NewTransaction(nonce, to, value, 1_000_000, gasPrice, data), signer, key)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func importTreasuryChain(t *testing.T, genesis *Genesis, blocks types.Blocks) (*BlockChain, []types.Receipts) {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	bc, err := NewBlockChain(db, genesis, ethash.NewFaker(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bc.Stop(); db.Close() })
	if _, err := bc.InsertChain(blocks); err != nil {
		t.Fatal(err)
	}
	return bc, nil
}

func TestBaseFeeTreasuryIntegrationSignedSuccessRevertRefundAndAccounting(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	recipient := common.HexToAddress("0x1001")
	coinbase := common.HexToAddress("0x1002")
	refundContract := common.HexToAddress("0x1003")
	revertContract := common.HexToAddress("0x1004")
	cfg := treasuryIntegrationConfig(2, integrationTreasury)
	genesis := treasuryIntegrationGenesis(t, cfg, sender, recipient, coinbase, refundContract, revertContract)
	engine := ethash.NewFaker()
	genDB, blocks, receipts := GenerateChainWithGenesis(genesis, engine, 1, func(i int, b *BlockGen) {
		b.SetCoinbase(coinbase)
		signer := b.Signer()
		price := new(big.Int).Add(b.BaseFee(), big.NewInt(3))
		b.AddTx(signedLegacyTx(t, key, signer, 0, recipient, big.NewInt(17), price, nil))
		b.AddTx(signedLegacyTx(t, key, signer, 1, revertContract, big.NewInt(19), price, nil))
		b.AddTx(signedLegacyTx(t, key, signer, 2, refundContract, new(big.Int), price, nil))
	})
	_ = genDB
	if len(blocks) != 1 || len(receipts) != 1 || len(receipts[0]) != 3 {
		t.Fatalf("generated %d blocks and %d receipts", len(blocks), len(receipts[0]))
	}
	if receipts[0][1].Status != types.ReceiptStatusFailed {
		t.Fatalf("revert receipt status = %d", receipts[0][1].Status)
	}
	if receipts[0][2].GasUsed <= 21_000 || receipts[0][2].GasUsed >= 35_000 {
		t.Fatalf("refund receipt gas used = %d, want actual refund below pre-refund execution cost", receipts[0][2].GasUsed)
	}
	var receiptGas uint64
	for _, receipt := range receipts[0] {
		receiptGas += receipt.GasUsed
	}
	if receiptGas != blocks[0].GasUsed() {
		t.Fatalf("receipt gas sum = %d want block gas used %d", receiptGas, blocks[0].GasUsed())
	}
	block := blocks[0]
	bc, _ := importTreasuryChain(t, genesis, blocks)
	st, err := bc.StateAt(block.Root(), block.Number(), block.Time())
	if err != nil {
		t.Fatal(err)
	}
	used := new(big.Int).SetUint64(block.GasUsed())
	baseFee := new(big.Int).Mul(block.BaseFee(), used)
	wantTreasury := baseFee
	if got := st.GetBalance(integrationTreasury).ToBig(); got.Cmp(wantTreasury) != 0 {
		t.Fatalf("treasury = %v want %v", got, wantTreasury)
	}
	// The sender delta includes value and the exact charged gas price for all three txs.
	gasPrice := new(big.Int).Add(block.BaseFee(), big.NewInt(3))
	wantSender := new(big.Int).Mul(gasPrice, used)
	wantSender.Add(wantSender, big.NewInt(17))
	startSender := new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
	wantSender.Sub(startSender, wantSender)
	if got := st.GetBalance(sender).ToBig(); got.Cmp(wantSender) != 0 {
		t.Fatalf("sender = %v want %v", got, wantSender)
	}
	// Tips and ordinary transfers are separate from the treasury credit.
	wantRecipient := new(big.Int).Add(big.NewInt(11), big.NewInt(17))
	if got := st.GetBalance(recipient).ToBig(); got.Cmp(wantRecipient) != 0 {
		t.Fatalf("recipient = %v want %v", got, wantRecipient)
	}
	wantCoinbase := new(big.Int).Add(big.NewInt(13), ethash.ConstantinopleBlockReward.ToBig())
	wantCoinbase.Add(wantCoinbase, new(big.Int).Mul(big.NewInt(3), used))
	if got := st.GetBalance(coinbase).ToBig(); got.Cmp(wantCoinbase) != 0 {
		t.Fatalf("coinbase = %v want %v", got, wantCoinbase)
	}
}

func TestBaseFeeTreasuryIntegrationRejectsOmittedAndWrongAddressRoots(t *testing.T) {
	key, _ := crypto.GenerateKey()
	sender := crypto.PubkeyToAddress(key.PublicKey)
	recipient := common.HexToAddress("0x2001")
	coinbase := common.HexToAddress("0x2002")
	wrong := common.HexToAddress("0x2003")
	cfg := treasuryIntegrationConfig(2, integrationTreasury)
	genesis := treasuryIntegrationGenesis(t, cfg, sender, recipient, coinbase, common.HexToAddress("0x2004"), common.HexToAddress("0x2005"))
	engine := ethash.NewFaker()
	_, valid, _ := GenerateChainWithGenesis(genesis, engine, 1, func(i int, b *BlockGen) {
		b.SetCoinbase(coinbase)
		b.AddTx(signedLegacyTx(t, key, b.Signer(), 0, recipient, big.NewInt(1), new(big.Int).Add(b.BaseFee(), big.NewInt(1)), nil))
	})
	// The expected treasury rule accepts its own generated block as a positive control.
	if _, err := importTreasuryChain(t, genesis, valid); err != nil {
		t.Fatalf("valid treasury allocation rejected: %v", err)
	}
	// A stock/no-rule generator produces the same header/body but an old-rule state root.
	noRule := *genesis
	noRule.Config = treasuryIntegrationConfig(1<<63-1, integrationTreasury)
	_, omitted, _ := GenerateChainWithGenesis(&noRule, engine, 1, func(i int, b *BlockGen) {
		b.SetCoinbase(coinbase)
		b.AddTx(signedLegacyTx(t, key, b.Signer(), 0, recipient, big.NewInt(1), new(big.Int).Add(b.BaseFee(), big.NewInt(1)), nil))
	})
	// Generate a wrong-address root under the wrong activated treasury config.
	wrongGenesis := *genesis
	wrongGenesis.Config = treasuryIntegrationConfig(2, wrong)
	_, wrongAddress, _ := GenerateChainWithGenesis(&wrongGenesis, engine, 1, func(i int, b *BlockGen) {
		b.SetCoinbase(coinbase)
		b.AddTx(signedLegacyTx(t, key, b.Signer(), 0, recipient, big.NewInt(1), new(big.Int).Add(b.BaseFee(), big.NewInt(1)), nil))
	})
	for name, candidate := range map[string]types.Blocks{"omitted": omitted, "wrong-address": wrongAddress} {
		db := rawdb.NewMemoryDatabase()
		bc, err := NewBlockChain(db, genesis, engine, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = bc.InsertChain(candidate)
		bc.Stop()
		db.Close()
		if err == nil {
			t.Errorf("%s allocation unexpectedly imported", name)
		} else if !strings.Contains(err.Error(), "invalid merkle root") {
			t.Errorf("%s allocation error = %v, want invalid merkle root", name, err)
		}
	}
}

func TestBaseFeeTreasuryIntegrationStockChainRejectsActivatedAllocation(t *testing.T) {
	key, _ := crypto.GenerateKey()
	sender := crypto.PubkeyToAddress(key.PublicKey)
	recipient := common.HexToAddress("0x3001")
	cfg := treasuryIntegrationConfig(2, integrationTreasury)
	genesis := treasuryIntegrationGenesis(t, cfg, sender, recipient, common.HexToAddress("0x3002"), common.HexToAddress("0x3003"), common.HexToAddress("0x3004"))
	_, blocks, _ := GenerateChainWithGenesis(genesis, ethash.NewFaker(), 1, func(i int, b *BlockGen) {
		b.AddTx(signedLegacyTx(t, key, b.Signer(), 0, recipient, big.NewInt(1), new(big.Int).Add(b.BaseFee(), big.NewInt(1)), nil))
	})

	stockGenesis := *genesis
	stockCfg := *cfg
	stockCfg.BaseFeeTreasuryTime = nil
	stockCfg.BaseFeeTreasury = common.Address{}
	stockGenesis.Config = &stockCfg
	db := rawdb.NewMemoryDatabase()
	bc, err := NewBlockChain(db, &stockGenesis, ethash.NewFaker(), nil)

	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer bc.Stop()
	_, err = bc.InsertChain(blocks)
	if err == nil {
		t.Fatal("stock chain accepted activated treasury allocation")
	}
}

func TestBaseFeeTreasuryIntegrationReorgAcrossActivation(t *testing.T) {
	key, _ := crypto.GenerateKey()
	sender := crypto.PubkeyToAddress(key.PublicKey)
	recipient := common.HexToAddress("0x4001")
	coinbase := common.HexToAddress("0x4002")
	cfg := treasuryIntegrationConfig(15, integrationTreasury)
	genesis := treasuryIntegrationGenesis(t, cfg, sender, recipient, coinbase, common.HexToAddress("0x4003"), common.HexToAddress("0x4004"))
	engine := ethash.NewFaker()
	genDB, canonical, _ := GenerateChainWithGenesis(genesis, engine, 2, nil)
	if canonical[0].Time() >= 15 || canonical[1].Time() < 15 {
		t.Fatalf("canonical blocks do not straddle activation: times %d,%d", canonical[0].Time(), canonical[1].Time())
	}
	fork, _ := GenerateChain(cfg, canonical[0], engine, genDB, 3, func(i int, b *BlockGen) {
		b.SetCoinbase(coinbase)
		if i == 0 {
			b.AddTx(signedLegacyTx(t, key, b.Signer(), 0, recipient, big.NewInt(5), new(big.Int).Add(b.BaseFee(), big.NewInt(2)), nil))
		}
	})
	db := rawdb.NewMemoryDatabase()
	bc, err := NewBlockChain(db, genesis, engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer bc.Stop()
	if _, err := bc.InsertChain(canonical); err != nil {
		t.Fatal(err)
	}
	if _, err := bc.InsertChain(fork); err != nil {
		t.Fatal(err)
	}
	if got := bc.CurrentBlock().Hash(); got != fork[len(fork)-1].Hash() {
		t.Fatalf("reorg head = %s want %s", got, fork[len(fork)-1].Hash())
	}
	st, err := bc.StateAt(fork[len(fork)-1].Root(), fork[len(fork)-1].Number(), fork[len(fork)-1].Time())
	if err != nil {
		t.Fatal(err)
	}
	var wantTreasury big.Int
	for _, block := range fork {
		if cfg.IsBaseFeeTreasury(block.Number(), block.Time()) {
			wantTreasury.Add(&wantTreasury, new(big.Int).Mul(block.BaseFee(), new(big.Int).SetUint64(block.GasUsed())))
		}
	}
	if got := st.GetBalance(integrationTreasury).ToBig(); got.Cmp(&wantTreasury) != 0 {
		t.Fatalf("post-reorg treasury = %v want exact basefee*gas total %v", got, &wantTreasury)
	}
	beforeReplay := new(big.Int).Set(st.GetBalance(integrationTreasury).ToBig())
	if _, err := bc.InsertChain(fork); err != nil {
		t.Fatal(err)
	}
	replayed, err := bc.StateAt(fork[len(fork)-1].Root(), fork[len(fork)-1].Number(), fork[len(fork)-1].Time())
	if err != nil {
		t.Fatal(err)
	}
	if got := replayed.GetBalance(integrationTreasury).ToBig(); got.Cmp(beforeReplay) != 0 {
		t.Fatalf("replaying fork duplicated treasury credit: before %v after %v", beforeReplay, got)
	}
	if got := st.GetBalance(recipient).ToBig(); got.Cmp(big.NewInt(16)) != 0 {
		t.Fatalf("post-reorg recipient = %v want 16", got)
	}
}
