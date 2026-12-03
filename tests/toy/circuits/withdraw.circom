pragma circom 2.1.0;

// Toy statement producer used by the smoke test.
template Withdraw() {
    signal input secret;
    signal input root;
    signal input nullifier;
    signal input recipient;
    signal output ok;
    signal sq;
    sq <== secret * secret;
    ok <== sq + root;
    nullifier * 0 === 0;
}

component main {public [root, nullifier]} = Withdraw();
