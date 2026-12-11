//go:build bluu_rehearsal

package catalyst

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/bluuapproval"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
)

func TestBluuPragueCertifiedDeposit(t *testing.T) {
	testBluuPragueCertifiedDeposit(t, 5, 4)
}

func TestBluuPragueTwentyFiveLiveSeats(t *testing.T) {
	testBluuPragueCertifiedDeposit(t, 25, 17)
}

func testBluuPragueCertifiedDeposit(t *testing.T, seatCount, quorum int) {
	t.Helper()
	f := makeBluuPragueFixture(t, seatCount)
	gen := f.genesis
	registry := gen.Config.BluuApproval.Registry
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	buildNode, builder := bluuStartNode(t, gen, true)
	importNode, importer := bluuStartNode(t, gen)
	buildAPI := newConsensusAPIWithoutHeartbeat(builder)
	buildRPC := bluuEngineClient(t, buildAPI)
	importRPC := bluuEngineClient(t, newConsensusAPIWithoutHeartbeat(importer))
	parent := builder.BlockChain().Genesis().Hash()
	beacon := common.Hash{1}
	attrs := engine.PayloadAttributes{Timestamp: 1, BeaconRoot: &beacon, Withdrawals: []*types.Withdrawal{}}
	probe := &types.Header{Number: common.Big1, ParentHash: parent, ParentBeaconRoot: &beacon, Time: attrs.Timestamp}
	t.Run("wrongRuntimePin", func(t *testing.T) {
		wrongGenesis, wrongConfig, wrongApproval := *gen, *gen.Config, *gen.Config.BluuApproval
		wrongApproval.RegistryCodeHash[0] ^= 1
		wrongConfig.BluuApproval, wrongGenesis.Config = &wrongApproval, &wrongConfig
		_, node := bluuStartNode(t, &wrongGenesis)
		if _, err := node.BlockChain().BluuRules(probe); err == nil || !strings.Contains(err.Error(), "unexpected Bluu v3 registry runtime code at parent") {
			t.Fatalf("expected parent runtime pin failure, got %v", err)
		}
	})
	for _, service := range []*eth.Ethereum{builder, importer} {
		rules, err := service.BlockChain().BluuRules(probe)
		if err != nil || rules == nil || rules.Dynamic == nil {
			t.Fatalf("runtime-pinned parent roster: %v", err)
		}
		live := rules.Dynamic.LiveSeats()
		if len(live) != seatCount || rules.Dynamic.Quorum() != quorum {
			t.Fatalf("want %d live seats and %d approvals, got %d and %d", seatCount, quorum, len(live), rules.Dynamic.Quorum())
		}
		for i, seat := range live {
			if seat.Index != uint16(i+1) || seat.Address != bluuKeyAddress(f.signers[i]) || seat.Admitted != 0 || seat.LastLiveness != 0 {
				t.Fatalf("unexpected founder seat %d: %+v", i, seat)
			}
		}
	}
	depositTx, wantRequests := bluuDeposit(t, gen.Config)
	// Rotate seat 1 in the same child that it approves. Only the parent key
	// can authorize the child, and only the old binding earns participation.
	operator := bluuKeyAddress(f.operators[0])
	replacement := bluuTestKey(t, 45)
	rotationData, err := bluuABI(`[{"type":"function","name":"setSigningKey","inputs":[{"type":"address"},{"type":"bytes"}]}]`).Pack("setSigningKey", bluuKeyAddress(replacement), []byte(bluuKeyProof(t, registry, operator, replacement, 2)))
	if err != nil {
		t.Fatal(err)
	}
	rotateTx := types.MustSignNewTx(f.operators[0], types.LatestSigner(gen.Config), &types.LegacyTx{To: &registry, Data: rotationData, Gas: 400_000, GasPrice: big.NewInt(4 * params.InitialBaseFee)})
	certs := make(map[common.Hash][]byte)
	for _, tx := range []*types.Transaction{depositTx, rotateTx} {
		raw, err := tx.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		rules, err := builder.BlockChain().BluuRules(probe)
		if err != nil {
			t.Fatal(err)
		}
		roster, err := bluuapproval.NewDynamicRoster(rules.Dynamic.LiveSeats(), 0)
		if err != nil {
			t.Fatal(err)
		}
		digest := bluuapproval.DynamicMessage(rehearsalChainID, parent, parent, registry, uint64(seatCount), roster.Commitment(), raw)
		var votes []bluuapproval.DynamicVote
		for i, key := range f.signers[:quorum] {
			sig, err := crypto.Sign(digest[:], key)
			if err != nil {
				t.Fatal(err)
			}
			votes = append(votes, bluuapproval.DynamicVote{SeatID: uint16(i + 1), Signature: [65]byte(sig)})
		}
		short, err := bluuapproval.EncodeDynamicProof(votes[:quorum-1])
		if err != nil {
			t.Fatal(err)
		}
		if err := builder.APIBackend.StageBluuCertificate(tx, short, parent, beacon, attrs.Timestamp); err == nil {
			t.Fatalf("%d approvals passed a %d-vote requirement", quorum-1, quorum)
		}
		proof, err := bluuapproval.EncodeDynamicProof(votes)
		if err != nil {
			t.Fatal(err)
		}
		if err := builder.APIBackend.StageBluuCertificate(tx, proof, parent, beacon, attrs.Timestamp); err != nil {
			t.Fatalf("staging %d parent signatures: %v", quorum, err)
		}
		certs[tx.Hash()] = proof
		if err := builder.TxPool().Add([]*types.Transaction{tx}, true)[0]; err != nil {
			t.Fatal(err)
		}
	}
	payload := bluuBuildPayload(t, ctx, buildAPI, buildRPC, parent, attrs)
	ep := payload.ExecutionPayload
	if len(ep.Transactions) != 2 || len(payload.Requests) != 1 || !bytes.Equal(payload.Requests[0], wantRequests) {
		t.Fatalf("wrong Prague envelope: tx count %d, requests %x", len(ep.Transactions), payload.Requests)
	}
	if ep.BluuApprovalBundle == nil || len(*ep.BluuApprovalBundle) != 2 || ep.BluuApprovalRoot == nil {
		t.Fatal("certificates or commitment missing from getPayloadV4 JSON")
	}
	for i, txBytes := range ep.Transactions {
		if !bytes.Equal((*ep.BluuApprovalBundle)[i], certs[crypto.Keccak256Hash(txBytes)]) {
			t.Fatalf("wallet bytes and certificate order mismatch at %d", i)
		}
	}
	block, err := engine.ExecutableDataToBlock(*ep, []common.Hash{}, &beacon, payload.Requests)
	if err != nil {
		t.Fatal(err)
	}
	reqDigest := sha256.Sum256(wantRequests)
	wantHash := common.Hash(sha256.Sum256(reqDigest[:]))
	header := block.Header()
	if header.RequestsHash == nil || *header.RequestsHash != wantHash || header.BluuApprovalRoot == nil || *header.BluuApprovalRoot != types.BluuBundleRoot(block.Body().BluuApprovalBundle) {
		t.Fatalf("Prague header does not commit both requests and certificate bundle: %v %v", header.RequestsHash, header.BluuApprovalRoot)
	}
	bluuImportPayload(t, ctx, importRPC, payload, beacon)
	bc := importer.BlockChain()
	if bc.CurrentBlock().Root != ep.StateRoot {
		t.Fatalf("imported state root %s != builder %s", bc.CurrentBlock().Root, ep.StateRoot)
	}
	receipts := bc.GetReceiptsByHash(block.Hash())
	if len(receipts) != 2 {
		t.Fatalf("expected two receipts, got %d", len(receipts))
	}
	for i, receipt := range receipts {
		if receipt.Status != types.ReceiptStatusSuccessful {
			t.Fatalf("tx %d reverted", i)
		}
		if receipt.TxHash == depositTx.Hash() {
			if len(receipt.Logs) != 1 || receipt.Logs[0].Address != gen.Config.DepositContractAddress {
				t.Fatalf("deposit or recorder logs leaked: %+v", receipt.Logs)
			}
		} else if receipt.TxHash == rotateTx.Hash() && len(receipt.Logs) != 1 {
			t.Fatalf("unexpected registry transaction log count %d", len(receipt.Logs))
		}
	}
	child := &types.Header{Number: common.Big2, ParentHash: block.Hash(), ParentBeaconRoot: &beacon, Time: attrs.Timestamp + 1}
	childRules, err := bc.BluuRules(child)
	if err != nil {
		t.Fatal(err)
	}
	seats := childRules.Dynamic.LiveSeats()
	if len(seats) != seatCount-1 || seats[0].Index != 2 || childRules.Dynamic.SeatedSigner(1) != bluuKeyAddress(replacement) || seats[seatCount-2].Index != uint16(seatCount) || seats[seatCount-2].LastLiveness != 0 {
		t.Fatalf("rotated or unvoted child seats received parent liveness credit: %+v", seats)
	}
	for _, got := range seats[:quorum-1] {
		if got.LastLiveness != 1 {
			t.Fatalf("recording did not refresh parent seat %d: %+v", got.Index, got)
		}
	}
	bluuCheckParticipation(t, ctx, importNode, registry, f, quorum)
	// Route the same certified block through the actual debug root replay.
	rawdb.WriteBadBlockWithDetails(importer.ChainDb(), block, &rawdb.ExecutionDetail{Reason: "private rehearsal debug replay fixture"})
	replay, err := eth.NewDebugAPI(importer).ReplayBadBlock(ctx, block.Hash())
	if err != nil || replay["buildStateRoot"] != block.Root() || replay["importStateRoot"] != block.Root() {
		t.Fatalf("debug replay root mismatch: %+v %v", replay, err)
	}
	// The new binding is admitted but not live until individually refreshed.
	// An empty child carrying its liveness signature does not earn rewards.
	bluuImportPayload(t, ctx, buildRPC, payload, beacon)
	if err := builder.TxPool().Sync(); err != nil {
		t.Fatal(err)
	}
	attrs.Timestamp++
	digest := bluuapproval.DynamicLivenessMessage(rehearsalChainID, parent, block.Hash(), registry, 1, bluuKeyAddress(replacement))
	sig, err := crypto.Sign(digest[:], replacement)
	if err != nil {
		t.Fatal(err)
	}
	record, err := bluuapproval.EncodeDynamicLiveness([]bluuapproval.DynamicVote{{SeatID: 1, Signature: [65]byte(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := builder.APIBackend.StageBluuLiveness(block.Hash(), attrs.Timestamp, record); err != nil {
		t.Fatal(err)
	}
	recovery := bluuBuildPayload(t, ctx, buildAPI, buildRPC, block.Hash(), attrs)
	rview := recovery.ExecutionPayload
	if len(rview.Transactions) != 0 || len(recovery.Requests) != 0 || rview.BluuApprovalBundle == nil || len(*rview.BluuApprovalBundle) != 1 || !bytes.Equal((*rview.BluuApprovalBundle)[0], record) {
		t.Fatalf("unexpected liveness-only Prague envelope: %+v", rview)
	}
	bluuImportPayload(t, ctx, importRPC, recovery, beacon)
	recoveredRules, err := bc.BluuRules(&types.Header{Number: big.NewInt(3), ParentHash: rview.BlockHash, ParentBeaconRoot: &beacon, Time: attrs.Timestamp + 1})
	if err != nil {
		t.Fatal(err)
	}
	recovered := recoveredRules.Dynamic.LiveSeats()
	if len(recovered) != seatCount || recoveredRules.Dynamic.Quorum() != quorum || recovered[0].Index != 1 || recovered[0].Admitted != 1 || recovered[0].LastLiveness != 2 {
		t.Fatalf("liveness-only block did not restore rotated seat: %+v", recovered)
	}
	bluuCheckParticipation(t, ctx, importNode, registry, f, quorum)
	// Give a fresh peer only the trusted head, not an Engine payload or archive.
	bluuImportPayload(t, ctx, buildRPC, recovery, beacon)
	t.Run("p2pCatchUp", func(t *testing.T) {
		fresh, freshService := bluuStartNode(t, gen, true)
		if freshService.BlockChain().CurrentBlock().Number.Sign() != 0 {
			t.Fatal("catch-up node must start from genesis")
		}
		fresh.Server().AddPeer(buildNode.Server().Self())
		bluuWait(t, ctx, "loopback ETH peer", func() bool { return fresh.Server().PeerCount() == 1 })
		trusted := builder.BlockChain().CurrentBlock()
		if trusted.Hash() != rview.BlockHash {
			t.Fatal("unexpected serving peer head")
		}
		if err := freshService.Downloader().BeaconSync(trusted, trusted); err != nil {
			t.Fatal(err)
		}
		bluuWait(t, ctx, "P2P import of liveness-only head", func() bool {
			return freshService.BlockChain().CurrentBlock().Hash() == trusted.Hash()
		})
		client := ethclient.NewClient(fresh.Attach())
		defer client.Close()
		for _, want := range []*types.Block{block, builder.BlockChain().GetBlockByHash(trusted.Hash())} {
			byNum, err := client.BlockByNumber(ctx, want.Number())
			if err != nil {
				t.Fatal(err)
			}
			byHash, err := client.BlockByHash(ctx, want.Hash())
			if err != nil {
				t.Fatal(err)
			}
			for _, got := range []*types.Block{byNum, byHash} {
				if got.Hash() != want.Hash() || got.Root() != want.Root() ||
					!slices.EqualFunc(got.Body().BluuApprovalBundle, want.Body().BluuApprovalBundle, bytes.Equal) {
					t.Fatalf("P2P/RPC carrier or state root differs at height %d", want.NumberU64())
				}
			}
		}
		bluuCheckParticipation(t, ctx, fresh, registry, f, quorum)
		freshReceipts := freshService.BlockChain().GetReceiptsByHash(block.Hash())
		if len(freshReceipts) != len(receipts) {
			t.Fatal("fresh peer lost certified block receipts")
		}
		for i := range receipts {
			if freshReceipts[i].TxHash != receipts[i].TxHash || freshReceipts[i].Status != receipts[i].Status {
				t.Fatal("fresh peer receipt differs")
			}
		}
	})
	var archive bytes.Buffer
	if err := bc.ExportN(&archive, 1, 1); err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("BLUU_REHEARSAL_OUTPUT"); dir != "" && seatCount == 5 {
		writeBluuFixtureJSON(t, filepath.Join(dir, "geth-prague-genesis.json"), gen)
		writeBluuFixtureJSON(t, filepath.Join(dir, "geth-prague-payload.json"), payload)
		if err := os.WriteFile(filepath.Join(dir, "geth-prague-block.rlp"), archive.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("chain=%d registry=%s runtimeHash=%s genesis=%s block=%s stateRoot=%s requestsHash=%s proofRoot=%s depositTx=%s", rehearsalChainID, registry, gen.Config.BluuApproval.RegistryCodeHash, parent, block.Hash(), block.Root(), *header.RequestsHash, *header.BluuApprovalRoot, depositTx.Hash())
}

func bluuWait(t *testing.T, ctx context.Context, label string, ready func() bool) {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s: %v", label, ctx.Err())
		case <-ticker.C:
		}
	}
}

func bluuStartNode(t *testing.T, genesis *core.Genesis, loopbackPeer ...bool) (*node.Node, *eth.Ethereum) {
	t.Helper()
	peers := p2p.Config{NoDiscovery: true, NoDial: true}
	if len(loopbackPeer) > 0 && loopbackPeer[0] {
		peers.ListenAddr = "127.0.0.1:0"
		peers.MaxPeers = 2
		peers.NoDial = false
	}
	stack, err := node.New(&node.Config{P2P: peers})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stack.Close() })
	config := ethconfig.Defaults
	config.Genesis = genesis
	config.SyncMode = ethconfig.FullSync
	service, err := eth.New(stack, &config)
	if err != nil {
		t.Fatal(err)
	}
	if err := stack.Start(); err != nil {
		t.Fatal(err)
	}
	service.SetSynced()
	return stack, service
}

func bluuEngineClient(t *testing.T, api *ConsensusAPI) *rpc.Client {
	t.Helper()
	srv := rpc.NewServer()
	t.Cleanup(srv.Stop)
	if err := srv.RegisterName("engine", api); err != nil {
		t.Fatal(err)
	}
	secret := [32]byte{7}
	http := httptest.NewServer(node.NewHTTPHandlerStack(srv, nil, nil, secret[:], true))
	t.Cleanup(http.Close)
	client, err := rpc.DialOptions(context.Background(), http.URL, rpc.WithHTTPAuth(node.NewJWTAuth(secret)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func bluuImportPayload(t *testing.T, ctx context.Context, client *rpc.Client, payload engine.ExecutionPayloadEnvelope, beacon common.Hash) {
	t.Helper()
	ep := payload.ExecutionPayload
	requests := make([]hexutil.Bytes, len(payload.Requests))
	for i, data := range payload.Requests {
		requests[i] = data
	}
	var status engine.PayloadStatusV1
	if err := client.CallContext(ctx, &status, "engine_newPayloadV4", ep, []common.Hash{}, beacon, requests); err != nil || status.Status != engine.VALID {
		t.Fatalf("Engine import rejected: %+v %v", status, err)
	}
	var canonical engine.ForkChoiceResponse
	if err := client.CallContext(ctx, &canonical, "engine_forkchoiceUpdatedV3", engine.ForkchoiceStateV1{HeadBlockHash: ep.BlockHash}, nil); err != nil || canonical.PayloadStatus.Status != engine.VALID {
		t.Fatalf("fork choice failed: %+v %v", canonical, err)
	}
}

func bluuBuildPayload(t *testing.T, ctx context.Context, api *ConsensusAPI, client *rpc.Client, parent common.Hash, attrs engine.PayloadAttributes) engine.ExecutionPayloadEnvelope {
	t.Helper()
	var fc engine.ForkChoiceResponse
	if err := client.CallContext(ctx, &fc, "engine_forkchoiceUpdatedV3", engine.ForkchoiceStateV1{HeadBlockHash: parent}, attrs); err != nil || fc.PayloadID == nil || fc.PayloadStatus.Status != engine.VALID {
		t.Fatalf("build forkchoice: %+v %v", fc, err)
	}
	// Wait for the normal tx-pool build without resolving the empty candidate.
	api.localBlocks.lock.RLock()
	pending := api.localBlocks.payloads[0].payload
	api.localBlocks.lock.RUnlock()
	timer := time.NewTicker(5 * time.Millisecond)
	defer timer.Stop()
	for {
		if full, _, _, _ := pending.FullBlockAndReceipts(); full != nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for full Prague payload")
		case <-timer.C:
		}
	}
	var envelope engine.ExecutionPayloadEnvelope
	if err := client.CallContext(ctx, &envelope, "engine_getPayloadV4", fc.PayloadID); err != nil || envelope.ExecutionPayload == nil {
		t.Fatalf("getPayloadV4: %v", err)
	}
	return envelope
}

func bluuCheckParticipation(t *testing.T, ctx context.Context, n *node.Node, registry common.Address, f bluuPragueFixture, quorum int) {
	t.Helper()
	contract := bluuABI(`[{"type":"function","name":"participationOf","inputs":[{"type":"address"}],"outputs":[{"type":"address"},{"type":"uint64"},{"type":"uint64"}]}]`)
	client := n.Attach()
	defer client.Close()
	for i, key := range f.operators {
		input, err := contract.Pack("participationOf", bluuKeyAddress(key))
		if err != nil {
			t.Fatal(err)
		}
		var res hexutil.Bytes
		if err := client.CallContext(ctx, &res, "eth_call", map[string]any{"to": registry, "input": hexutil.Bytes(input)}, "latest"); err != nil {
			t.Fatal(err)
		}
		out, err := contract.Unpack("participationOf", res)
		if err != nil {
			t.Fatal(err)
		}
		want := uint64(1)
		if i >= quorum {
			want = 0
		}
		if out[0] != f.recipients[i] || out[1] != want || out[2] != want {
			t.Fatalf("wrong parent participation for operator %d (two certs still count once): %v", i, out)
		}
	}
}

func bluuDeposit(t *testing.T, cfg *params.ChainConfig) (*types.Transaction, []byte) {
	t.Helper()
	// Deterministic deposit event bytes; this EL test does not assert BLS validity.
	pubkey := bytes.Repeat([]byte{0x12}, 48)
	credential := append([]byte{1}, make([]byte, 31)...)
	blsSig := bytes.Repeat([]byte{0x34}, 96)
	var amount [32]byte
	binary.LittleEndian.PutUint64(amount[:], 1_000_000*uint64(params.Ether/params.GWei))
	hashPair := func(a, b []byte) [32]byte { return sha256.Sum256(append(bytes.Clone(a), b...)) }
	p := hashPair(pubkey, make([]byte, 16))
	sig0 := sha256.Sum256(blsSig[:64])
	sig1 := hashPair(blsSig[64:], make([]byte, 32))
	sig := hashPair(sig0[:], sig1[:])
	left, right := hashPair(p[:], credential), hashPair(amount[:], sig[:])
	root := hashPair(left[:], right[:])
	a := bluuABI(`[{"type":"function","name":"deposit","inputs":[{"type":"bytes"},{"type":"bytes"},{"type":"bytes"},{"type":"bytes32"}]}]`)
	data, err := a.Pack("deposit", pubkey, credential, blsSig, root)
	if err != nil {
		t.Fatal(err)
	}
	tx := types.MustSignNewTx(testKey, types.LatestSigner(cfg), &types.LegacyTx{
		To: &cfg.DepositContractAddress, Data: data, Gas: 400_000, GasPrice: big.NewInt(3 * params.InitialBaseFee),
		Value: new(big.Int).Mul(big.NewInt(1_000_000), big.NewInt(params.Ether)),
	})
	want := bytes.Join([][]byte{{0}, pubkey, credential, amount[:8], blsSig, make([]byte, 8)}, nil)
	return tx, want
}

func bluuABI(s string) abi.ABI {
	a, err := abi.JSON(strings.NewReader(s))
	if err != nil {
		panic(err)
	}
	return a
}
