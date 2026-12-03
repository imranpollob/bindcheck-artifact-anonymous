#!/bin/sh
# usage: prep.sh [target|target-fixed]; copies router/types/libraries/interfaces of the snapshot into src/ (other contracts omitted: dependency submodules are stripped from snapshots)
cd "$(dirname "$0")"; W=${1:-target}
rm -rf src; mkdir src; cp -r $W/contracts/src/router $W/contracts/src/types $W/contracts/src/libraries $W/contracts/src/IBoundlessMarket.sol $W/contracts/src/IHitPoints.sol src/
