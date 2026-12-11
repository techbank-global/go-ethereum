package params

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestBaseFeeTreasuryActivationAndConfigValidation(t *testing.T) {
	activation := uint64(100)
	treasury := common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")
	config := &ChainConfig{
		ChainID:             big.NewInt(1),
		LondonBlock:         big.NewInt(0),
		BaseFeeTreasuryTime: &activation,
		BaseFeeTreasury:     treasury,
	}
	if config.IsBaseFeeTreasury(new(big.Int), 99) {
		t.Fatal("treasury rule active before configured timestamp")
	}
	if !config.IsBaseFeeTreasury(new(big.Int), 100) {
		t.Fatal("treasury rule inactive at configured timestamp")
	}
	if err := config.ValidateBaseFeeTreasury(); err != nil {
		t.Fatalf("valid treasury configuration rejected: %v", err)
	}
	config.BaseFeeTreasury = common.Address{}
	if err := config.ValidateBaseFeeTreasury(); err == nil {
		t.Fatal("missing treasury address accepted")
	}
}

func TestBaseFeeTreasuryConfigPersistsThroughJSON(t *testing.T) {
	activation := uint64(100)
	config := &ChainConfig{
		ChainID:             big.NewInt(1),
		LondonBlock:         big.NewInt(0),
		BaseFeeTreasuryTime: &activation,
		BaseFeeTreasury:     common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701"),
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ChainConfig
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.BaseFeeTreasuryTime == nil || *decoded.BaseFeeTreasuryTime != activation || decoded.BaseFeeTreasury != config.BaseFeeTreasury {
		t.Fatalf("treasury configuration did not persist: %#v", decoded)
	}
}

func TestBaseFeeTreasuryConfigCompatibility(t *testing.T) {
	activation := uint64(100)
	changed := uint64(200)
	treasury := common.HexToAddress("0x45550a964135B427a35D32799c37D630f8386701")
	stored := &ChainConfig{ChainID: big.NewInt(1), LondonBlock: big.NewInt(0), BaseFeeTreasuryTime: &activation, BaseFeeTreasury: treasury}
	updated := &ChainConfig{ChainID: big.NewInt(1), LondonBlock: big.NewInt(0), BaseFeeTreasuryTime: &changed, BaseFeeTreasury: treasury}
	if err := stored.CheckCompatible(updated, 0, 90); err != nil {
		t.Fatalf("pre-activation config update should be compatible: %v", err)
	}
	if err := stored.CheckCompatible(updated, 0, 100); err == nil {
		t.Fatal("post-activation config update accepted")
	}
}
