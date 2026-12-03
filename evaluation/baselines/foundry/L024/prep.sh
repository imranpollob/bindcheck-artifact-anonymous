#!/bin/sh
# usage: prep.sh [target|target-fixed]; copies hub, libs, constants, interfaces, upgradeable base into src/
cd "$(dirname "$0")"; W=${1:-target}; C=$W/contracts/contracts
rm -rf src; mkdir src
cp $C/IdentityVerificationHubImplV2.sol src/; for d in libraries constants interfaces upgradeable abstract; do cp -r $C/$d src/; done
