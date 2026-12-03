#!/bin/sh
# L021 fixed uses the same harness as L015 (vuln snapshot is identical for L015/L021); harness source lives in ../L015/test
cd "$(dirname "$0")"
mkdir -p target/packages/contracts/contracts/test/fuzzbase
cp ../L015/test/Harness.t.sol target/packages/contracts/contracts/test/fuzzbase/Harness.t.sol
rm -rf target/packages/contracts/common; cp -r ../common target/packages/contracts/common
