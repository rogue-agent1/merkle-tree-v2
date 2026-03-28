#!/usr/bin/env python3
"""merkle_tree_v2 - Merkle tree with proofs."""
import argparse, hashlib, json, sys

def sha256(data):
    if isinstance(data, str): data = data.encode()
    return hashlib.sha256(data).hexdigest()

class MerkleTree:
    def __init__(self, leaves):
        self.leaves = [sha256(l) for l in leaves]
        self.tree = self._build()

    def _build(self):
        tree = [self.leaves[:]]
        level = self.leaves[:]
        while len(level) > 1:
            if len(level) % 2: level.append(level[-1])
            next_level = []
            for i in range(0, len(level), 2):
                next_level.append(sha256(level[i] + level[i+1]))
            tree.append(next_level)
            level = next_level
        return tree

    @property
    def root(self): return self.tree[-1][0] if self.tree[-1] else None

    def proof(self, index):
        proof = []
        for level in self.tree[:-1]:
            if index % 2 == 0:
                sibling = index + 1 if index + 1 < len(level) else index
                proof.append(("right", level[sibling]))
            else:
                proof.append(("left", level[index - 1]))
            index //= 2
        return proof

    @staticmethod
    def verify(leaf, proof, root):
        h = sha256(leaf)
        for side, sibling in proof:
            if side == "left": h = sha256(sibling + h)
            else: h = sha256(h + sibling)
        return h == root

    def display(self):
        for i, level in enumerate(self.tree):
            print(f"Level {i} ({len(level)} nodes):")
            for j, h in enumerate(level):
                print(f"  [{j}] {h[:16]}...")

def main():
    p = argparse.ArgumentParser(description="Merkle tree")
    sub = p.add_subparsers(dest="cmd")
    b = sub.add_parser("build"); b.add_argument("items", nargs="+")
    pr = sub.add_parser("prove"); pr.add_argument("items", nargs="+"); pr.add_argument("-i","--index",type=int,required=True)
    sub.add_parser("demo")
    a = p.parse_args()
    if a.cmd == "build":
        mt = MerkleTree(a.items); mt.display()
        print(f"\nRoot: {mt.root}")
    elif a.cmd == "prove":
        mt = MerkleTree(a.items)
        proof = mt.proof(a.index)
        print(f"Proof for item {a.index} ('{a.items[a.index]}'):")
        for side, h in proof: print(f"  {side}: {h[:16]}...")
        valid = MerkleTree.verify(a.items[a.index], proof, mt.root)
        print(f"Valid: {valid}")
    elif a.cmd == "demo":
        items = ["tx1","tx2","tx3","tx4","tx5"]
        mt = MerkleTree(items)
        print(f"Root: {mt.root[:16]}...")
        for i, item in enumerate(items):
            proof = mt.proof(i)
            valid = MerkleTree.verify(item, proof, mt.root)
            print(f"  {item}: proof valid={valid} ({len(proof)} nodes)")
        print(f"\nTampered 'tx1_fake': {MerkleTree.verify('tx1_fake', mt.proof(0), mt.root)}")
    else: p.print_help()

if __name__ == "__main__": main()
