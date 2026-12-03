#!/bin/sh
# copy contracts of the chosen snapshot into src/ (interfaces/ and src/ layout preserved: ../../interfaces)
cd "$(dirname "$0")"; W=${1:-target}
rm -rf src interfaces; mkdir -p src; cp -r $W/packages/contracts/src/. src/; cp -r $W/packages/contracts/interfaces ./interfaces
