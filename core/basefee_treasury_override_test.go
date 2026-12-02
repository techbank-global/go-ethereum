package core

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
)

func TestBaseFeeTreasuryOverridePersistsWithoutChangingGenesis(t *testing.T) {
	activation := uint64(100)
	treasury := common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")
	genesisConfig := new(params.ChainConfig)
	*genesisConfig = *params.TestChainConfig
	genesisConfig.ChainID = big.NewInt(20261024)
	genesisConfig.TerminalTotalDifficulty = new(big.Int)
	genesis := &Genesis{Config: genesisConfig}
	db := rawdb.NewMemoryDatabase()
	triedb := triedb.NewDatabase(db, triedb.HashDefaults)
	defer triedb.Close()
	_, before, _, err := SetupGenesisBlockWithOverride(db, triedb, genesis, nil, nil)
	if err != nil {
		t.Fatalf("write genesis: %v", err)
	}
	cfg, after, compat, err := SetupGenesisBlockWithOverride(db, triedb, nil, &ChainOverrides{
		OverrideBaseFeeTreasuryTime: &activation,
		OverrideBaseFeeTreasury:     &treasury,
	}, nil)
	if err != nil || compat != nil {
		t.Fatalf("apply override: cfg=%v compat=%v err=%v", cfg, compat, err)
	}
	if before != after {
		t.Fatalf("override changed genesis hash: before=%s after=%s", before, after)
	}
	if cfg.BaseFeeTreasuryTime == nil || *cfg.BaseFeeTreasuryTime != activation || cfg.BaseFeeTreasury != treasury {
		t.Fatalf("override missing from returned config: %#v", cfg)
	}
	stored := rawdb.ReadChainConfig(db, before)
	if stored.BaseFeeTreasuryTime == nil || *stored.BaseFeeTreasuryTime != activation || stored.BaseFeeTreasury != treasury {
		t.Fatalf("override not persisted in database: %#v", stored)
	}
	restarted, hash, compat, err := SetupGenesisBlockWithOverride(db, triedb, nil, nil, nil)
	if err != nil || compat != nil || hash != before || restarted.BaseFeeTreasuryTime == nil || *restarted.BaseFeeTreasuryTime != activation || restarted.BaseFeeTreasury != treasury {
		t.Fatalf("override lost after no-flags restart: hash=%s compat=%v err=%v config=%#v", hash, compat, err, restarted)
	}
}

func TestBaseFeeTreasuryOverrideRejectsActivatedChangesWithoutRewind(t *testing.T) {
	for _, changeAddress := range []bool{false, true} {
		t.Run(map[bool]string{false: "timestamp", true: "address"}[changeAddress], func(t *testing.T) {
			activation := uint64(100)
			treasury := common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")
			config := *params.TestChainConfig
			config.ChainID = big.NewInt(20261024)
			config.BaseFeeTreasuryTime = &activation
			config.BaseFeeTreasury = treasury
			db := rawdb.NewMemoryDatabase()
			trie := triedb.NewDatabase(db, triedb.HashDefaults)
			defer trie.Close()
			_, genesisHash, _, err := SetupGenesisBlockWithOverride(db, trie, &Genesis{Config: &config}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			head := &types.Header{Number: big.NewInt(1), Time: 200}
			rawdb.WriteHeader(db, head)
			rawdb.WriteHeadHeaderHash(db, head.Hash())
			newTime, newTreasury := activation, treasury
			if changeAddress {
				newTreasury = common.HexToAddress("0x1234")
			} else {
				newTime = 300
			}
			_, _, _, err = SetupGenesisBlockWithOverride(db, trie, nil, &ChainOverrides{OverrideBaseFeeTreasuryTime: &newTime, OverrideBaseFeeTreasury: &newTreasury}, nil)
			if err == nil {
				t.Fatal("activated treasury change must be a fatal error, not an automatic-rewind request")
			}
			stored := rawdb.ReadChainConfig(db, genesisHash)
			if stored.BaseFeeTreasuryTime == nil || *stored.BaseFeeTreasuryTime != activation || stored.BaseFeeTreasury != treasury || rawdb.ReadHeadHeaderHash(db) != head.Hash() {
				t.Fatal("rejected override changed persisted config or chain head")
			}
		})
	}
}

func TestBaseFeeTreasuryOverrideRequiresPair(t *testing.T) {
	activation := uint64(100)
	if err := (&ChainOverrides{OverrideBaseFeeTreasuryTime: &activation}).validate(); err == nil {
		t.Fatal("timestamp-only override accepted")
	}
}
