#!/bin/sh
# copy harness into the (copied) snapshot target dir; project-wide foundry.toml in target/ already adjusted (see HARNESS.md)
cd "$(dirname "$0")"
mkdir -p target/packages/contracts/contracts/test/fuzzbase target/fuzztest
cp test/Harness.t.sol target/packages/contracts/contracts/test/fuzzbase/Harness.t.sol
rm -rf target/packages/contracts/common; cp -r ../common target/packages/contracts/common
cp test/OOTB.t.sol target/packages/contracts/contracts/test/fuzzbase/OOTB.t.sol
