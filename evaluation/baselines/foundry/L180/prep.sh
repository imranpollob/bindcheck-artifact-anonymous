#!/bin/sh
# usage: prep.sh [target|target-fixed]; harness is copied into the (copied) snapshot's contracts/test; deps cloned in lib/ (OZ 5.1.0, risc0-ethereum v1.3.1, solmate, OZ foundry upgrades, forge-std)
cd "$(dirname "$0")"; W=${1:-target}
cp test/FuzzHarness.t.sol $W/contracts/test/FuzzHarness.t.sol
cp test/OOTB.t.sol $W/contracts/test/OOTB.t.sol
sed -i "s/function setUp() public {/function setUp() public virtual {/" $W/contracts/test/BoundlessMarket.t.sol  # target copy only: make setUp overridable for OOTB
rm -rf $W/common; cp -r ../common $W/common
