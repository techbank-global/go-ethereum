// Run from contract-script with a fresh scratch directory. Public test keys only.
const { createRequire } = require('node:module');
const { execFileSync } = require('node:child_process');
const { writeFileSync } = require('node:fs');
const local = createRequire(process.cwd() + '/package.json');
const { Wallet, Interface, AbiCoder, id, keccak256, getCreateAddress, toBeHex, parseEther } = local('ethers');
const { compileSources } = local('./scripts/compile.cjs');
const dir = process.argv[2];
const wallet = n => new Wallet(toBeHex(n, 32));
const governor = wallet(100);
const founders = Array.from({length: 5}, (_, i) => wallet(101 + i));
const params = local('./genesis.params.json');
params.chainId = 963611025;
params.governor = governor.address;
params.founders = founders.map(w => w.address);
const registry = params.contracts.registry;
writeFileSync(dir + '/params.json', JSON.stringify(params), {flag:'wx'});
const manifest = JSON.parse(execFileSync(process.execPath, ['scripts/genesis.cjs', 'templates/execution-genesis.json', dir + '/params.json', dir + '/genesis.json']));
const src = 'deposit-registry/src/UpgradeableHigherAuthorityNodeRegistry.sol';
const compiled = compileSources({'V2.sol': {content: `pragma solidity ^0.8.22;
import "${src}";
import "@openzeppelin/contracts/proxy/transparent/ProxyAdmin.sol";
contract V2 is UpgradeableHigherAuthorityNodeRegistry {
    function checkV2(address voter, address abstainer) external view {
        (address recipient, uint64 count, uint64 last) = this.participationOf(voter);
        require(recipient == voter && count == 2 && last == block.number - 1);
        (, uint64 missed,) = this.participationOf(abstainer);
        require(missed == 0);
        require(this.activeCollectorCount() == 1 && this.collectorRevision() == 1);
    }
}`}}, 'shanghai', {enabled:true, runs:200});
const v2 = compiled['V2.sol'].V2;
const abi = new Interface(v2.abi);
const admin = new Interface(compiled['@openzeppelin/contracts/proxy/transparent/ProxyAdmin.sol'].ProxyAdmin.abi);
async function generate() {
    const setup = [], enforced = [];
    const nonces = new Map();
    async function send(list, from, to, data, value = 0n) {
        const nonce = nonces.get(from) || 0;
        nonces.set(from, nonce + 1);
        list.push(await from.signTransaction({type:0, chainId:params.chainId, nonce, gasPrice:60000000000n,
            gasLimit:to == null ? 7000000 : data === '0x' ? 21000 : 600000, to, data, value}));
    }
    for (const founder of founders) await send(setup, governor, founder.address, '0x', parseEther('1'));
    await send(setup, governor, registry, abi.encodeFunctionData('registerCollector', [id('test TLS fingerprint')]));
    for (const founder of founders.slice(0,3)) await send(setup, founder, registry, abi.encodeFunctionData('approveCollector', [governor.address, 1]));
    for (const [i, founder] of founders.entries()) {
        const signer = wallet(i + 1);
        const digest = keccak256(AbiCoder.defaultAbiCoder().encode(
            ['bytes32','uint256','address','address','address','uint256','uint256'],
            [id('bluu/ha-registry/signing-key/v3'), params.chainId, registry, founder.address, signer.address, 0, 1]));
        await send(setup, founder, registry, abi.encodeFunctionData('setSigningKey', [signer.address, signer.signingKey.sign(digest).serialized]));
    }
    const next = getCreateAddress({from:governor.address, nonce:nonces.get(governor)});
    await send(enforced, governor, null, '0x' + v2.evm.bytecode.object);
    await send(enforced, governor, manifest.contracts.registry.admin, admin.encodeFunctionData('upgradeAndCall', [registry, next, '0x']));
    await send(enforced, governor, registry, abi.encodeFunctionData('checkV2', [founders[0].address, founders[4].address]));
    writeFileSync(dir + '/transactions.json', JSON.stringify({setup, enforced, next}), {flag:'wx'});
}
generate().catch(err => { console.error(err); process.exitCode = 1; });
