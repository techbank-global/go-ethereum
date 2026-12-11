//go:build bluu_rehearsal

package catalyst

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

const rehearsalChainID = 963611025

func bluuTestKey(t *testing.T, id byte) *ecdsa.PrivateKey {
	t.Helper()
	// Deliberately public, reproducible private test keys. Never fund on a live chain.
	seed := sha256.Sum256(append([]byte("bluu-prague-engine-rehearsal"), id))
	key, err := crypto.ToECDSA(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func bluuKeyAddress(key *ecdsa.PrivateKey) common.Address {
	return crypto.PubkeyToAddress(key.PublicKey)
}

func bluuKeyProof(t *testing.T, registry, operator common.Address, signer *ecdsa.PrivateKey, nonce uint64) hexutil.Bytes {
	t.Helper()
	var abi [7 * 32]byte
	domain := crypto.Keccak256Hash([]byte("bluu/ha-registry/signing-key/v3"))
	copy(abi[:32], domain[:])
	big.NewInt(rehearsalChainID).FillBytes(abi[32:64])
	copy(abi[76:96], registry[:])
	copy(abi[108:128], operator[:])
	addr := bluuKeyAddress(signer)
	copy(abi[140:160], addr[:])
	// Founders have application ID 0.
	new(big.Int).SetUint64(nonce).FillBytes(abi[192:])
	proof, err := crypto.Sign(crypto.Keccak256(abi[:]), signer)
	if err != nil {
		t.Fatal(err)
	}
	proof[64] += 27
	return proof
}

type bluuPragueFixture struct {
	genesis    *core.Genesis
	operators  []*ecdsa.PrivateKey
	signers    []*ecdsa.PrivateKey
	recipients []common.Address
}

func makeBluuPragueFixture(t *testing.T, seatCount int) bluuPragueFixture {
	t.Helper()
	forge, contracts := os.Getenv("BLUU_FORGE"), os.Getenv("BLUU_CONTRACTS")
	if forge == "" && contracts == "" {
		t.Skip("set BLUU_FORGE (Forge binary) and BLUU_CONTRACTS (deposit-registry directory) to run the private rehearsal")
	}
	if !filepath.IsAbs(forge) || !filepath.IsAbs(contracts) {
		t.Fatal("BLUU_FORGE and BLUU_CONTRACTS must be absolute paths")
	}
	registry := common.HexToAddress("0x100000")
	deposit := common.HexToAddress("0x200000")
	dir := t.TempDir()
	manifestPath, allocPath := filepath.Join(dir, "manifest.json"), filepath.Join(dir, "registry.json")
	var f bluuPragueFixture
	var operators, signers, recipients []common.Address
	var proofs []hexutil.Bytes
	base, stride := byte(10), byte(10)
	if seatCount > 5 {
		base, stride = 50, 30
	}
	for i := 0; i < seatCount; i++ {
		id := base + byte(i)
		operator, signer, recipient := bluuTestKey(t, id), bluuTestKey(t, id+stride), bluuTestKey(t, id+2*stride)
		f.operators = append(f.operators, operator)
		f.signers = append(f.signers, signer)
		operators = append(operators, bluuKeyAddress(operator))
		signers = append(signers, bluuKeyAddress(signer))
		recipients = append(recipients, bluuKeyAddress(recipient))
		proofs = append(proofs, bluuKeyProof(t, registry, bluuKeyAddress(operator), signer, 1))
	}
	f.recipients = recipients
	manifest := map[string]any{
		"chainId": rehearsalChainID, "timestamp": 0, "registry": registry,
		"operators": operators, "withdrawRecipients": recipients, "signers": signers, "proofs": proofs,
		"collectorOperator": bluuKeyAddress(bluuTestKey(t, 40)), "collectorFingerprint": common.Hash{1},
	}
	writeBluuFixtureJSON(t, manifestPath, manifest)
	config, err := os.ReadFile(filepath.Join(contracts, "foundry.toml"))
	if err != nil {
		t.Fatal(err)
	}
	// Grant the script only its fixture directory and normal artifact access.
	config = fmt.Appendf(config, "\nfs_permissions = [{ access = \"read-write\", path = %q }, { access = \"read\", path = \"out\" }]\n", dir)
	configPath := filepath.Join(dir, "foundry.toml")
	if err := os.WriteFile(configPath, config, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(forge, "script", "--root", contracts, "--offline", "script/BuildBluuRegistryGenesis.s.sol:BuildBluuRegistryGenesis", "--sig", "run(string,string)", manifestPath, allocPath)
	cmd.Dir = contracts
	cmd.Env = append(os.Environ(), "FOUNDRY_CONFIG="+configPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Forge bootstrap: %v\n%s", err, out)
	}
	var predeploy struct {
		ChainID          uint64
		Registry         common.Address
		RegistryCodeHash common.Hash
		Alloc            types.GenesisAlloc
	}
	readBluuFixtureJSON(t, allocPath, &predeploy)
	if predeploy.ChainID != rehearsalChainID || predeploy.Registry != registry || len(predeploy.Alloc[registry].Storage) == 0 ||
		crypto.Keccak256Hash(predeploy.Alloc[registry].Code) != predeploy.RegistryCodeHash {
		t.Fatalf("unexpected Forge bootstrap domain or runtime pin: chain %d registry %s pin %s", predeploy.ChainID, predeploy.Registry, predeploy.RegistryCodeHash)
	}
	var contract struct {
		DeployedBytecode struct{ Object hexutil.Bytes }
	}
	readBluuFixtureJSON(t, filepath.Join(contracts, "out", "DepositContract.sol", "DepositContract.json"), &contract)
	if len(contract.DeployedBytecode.Object) == 0 {
		t.Fatal("Forge deposit contract artifact has no runtime")
	}
	// Seed the same zero subtree hashes as the DepositTree constructor.
	storage := make(map[common.Hash]common.Hash)
	var zero common.Hash
	for depth := byte(1); depth < 32; depth++ {
		zero = sha256.Sum256(append(zero.Bytes(), zero[:]...))
		storage[common.Hash{31: 33 + depth}] = zero
	}
	alloc := core.SystemContractAllocs()
	alloc[registry] = predeploy.Alloc[registry]
	alloc[deposit] = types.Account{Balance: new(big.Int), Nonce: 1, Code: contract.DeployedBytecode.Object, Storage: storage}
	fund := new(big.Int).Mul(big.NewInt(2_000_000), big.NewInt(params.Ether))
	alloc[testAddr] = types.Account{Balance: fund}
	alloc[operators[0]] = types.Account{Balance: fund}
	cfg := *params.AllDevChainProtocolChanges
	cfg.ChainID = big.NewInt(rehearsalChainID)
	cfg.OsakaTime, cfg.BogotaTime = nil, nil
	cfg.DepositContractAddress = deposit
	cfg.BluuApproval = &params.BluuApprovalConfig{Mode: params.BluuHADynamic, Registry: registry, RegistryCodeHash: predeploy.RegistryCodeHash}
	f.genesis = &core.Genesis{Config: &cfg, GasLimit: 30_000_000, Difficulty: new(big.Int), Alloc: alloc}
	return f
}

func writeBluuFixtureJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func readBluuFixtureJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}
