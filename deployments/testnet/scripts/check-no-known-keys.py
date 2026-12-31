#!/usr/bin/env python3
"""Refuses a new network whose files or genesis state hold a key everyone knows.

    check-no-known-keys.py <chain-spec.json> <authorities.txt> <governance-members.txt> <allocation.txt> <treasury hex>

The runtime's code holds two of these keys, as constants of its development preset. The code gives nobody any
right, so it is left out of the search. The all-zero key is looked for in the input files only: in the state,
zeros are ordinary empty fields.
"""
import json
import re
import sys

KNOWN = {
    "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d": "sr25519 Alice",
    "8eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48": "sr25519 Bob",
    "90b5ab205c6974c9ea841be688864633dc9ca8a357843eeacf2314649965fe22": "sr25519 Charlie",
    "306721211d5404bd9da88e0204360a1a9ab8b87c66c1bc2fcdd37f3c2222cc20": "sr25519 Dave",
    "e659a7a1628cdd93febc04a4e0646ea20e9f5f0ce097d9a05290d4a9e054df4e": "sr25519 Eve",
    "1cbd2d43530a44705ad088af313e18f80b53ef16b36177cd4b77b846f2a5f07c": "sr25519 Ferdie",
    "be5ddb1579b72e84524fc29e78609e3caf42e85aa118ebfe0b0ad404b5bdd25f": "sr25519 AliceStash",
    "fe65717dad0447d715f660a0a58411de509b42e6efb8375f562f58a554d5860e": "sr25519 BobStash",
    "1e07379407fecc4b89eb7dbd287c2c781cfb1907a96947a3eb18e4f8e7198625": "sr25519 CharlieStash",
    "e860f1b1c7227f7c22602f53f15af80747814dffd839719731ee3bba6edc126c": "sr25519 DaveStash",
    "8ac59e11963af19174d0b94d5d78041c233f55d2e19324665bafdfb62925af2d": "sr25519 EveStash",
    "101191192fc877c24d725b337120fa3edc63d227bbc92705db1e2cb65f56981a": "sr25519 FerdieStash",
    "ac859f8a216eeb1b320b4c76d118da3d7407fa523484d0a980126d3b4d0d220a": "sr25519 One",
    "1254f7017f0b8347ce7ab14f96d818802e7e9e0c0d1b7c9acb3c726b080e7a03": "sr25519 Two",
    "88dc3417d5058ec4b4503e0c12ea1a0a89be200fe98922423d4334014fa6b0ee": "ed25519 Alice",
    "d17c2d7823ebf260fd138f2d7e27d114c0145d968b5ff5006125f2414fadae69": "ed25519 Bob",
    "439660b36c6c03afafca027b910b4fecf99801834c62a5e6006f27d978de234f": "ed25519 Charlie",
    "5e639b43e0052c47447dac87d6fd2b6ec50bdd4d0f614e4299c665249bbd09d9": "ed25519 Dave",
    "1dfe3e22cc0d45c70779c1095f7489a8ef3cf52d62fbd8c2fa38c9f1723502b5": "ed25519 Eve",
    "568cb4a574c6d178feb39c27dfc8b3f789e5f5423e19c71633c748b9acf086b5": "ed25519 Ferdie",
    "451781cd0c5504504f69ceec484cc66e4c22a2b6a9d20fb1a426d91ad074a2a8": "ed25519 AliceStash",
    "292684abbb28def63807c5f6e84e9e8689769eb37b1ab130d79dbfbf1b9a0d44": "ed25519 BobStash",
    "dd6a6118b6c11c9c9e5a4f34ed3d545e2c74190f90365c60c230fa82e9423bb9": "ed25519 CharlieStash",
    "1d0432d75331ab299065bee79cdb1bdc2497c597a3087b4d955c67e3c000c1e2": "ed25519 DaveStash",
    "c833bdd2e1a7a18acc1c11f8596e2e697bb9b42d6b6051e474091a1d43a294d7": "ed25519 EveStash",
    "199d749dbf4b8135cb1f3c8fd697a390fc0679881a8a110c1d06375b3b62cd09": "ed25519 FerdieStash",
    "16f97016bbea8f7b45ae6757b49efc1080accc175d8f018f9ba719b60b0815e4": "ed25519 One",
    "5079bcd20fd97d7d2f752c4607012600b401950260a91821f73e692071c82bf5": "ed25519 Two",
}
CODE = "0x3a636f6465"


def main(spec_path, *inputs):
    *files, treasury = inputs
    found = []
    texts = [(name, open(name, encoding="utf-8").read()) for name in files] + [("treasury", treasury)]
    for name, text in texts:
        keys = re.findall(r"\b(?:0x)?([0-9a-f]{64})\b", re.sub(r"#.*", "", text).lower())
        if not keys:
            found.append(f"{name}: no 32-byte key at all")
        for key in keys:
            if key in KNOWN or key == "0" * 64:
                found.append(f"{name}: {KNOWN.get(key, 'the all-zero key')}")
    top = json.load(open(spec_path, encoding="utf-8"))["genesis"]["raw"]["top"]
    if CODE not in top or len(top) < 20:
        sys.exit("this is not a whole raw chain spec: export it with --raw")
    for entry, value in top.items():
        if entry.lower() == CODE:
            continue
        for key, who in KNOWN.items():
            if key in entry.lower() or key in str(value).lower():
                found.append(f"genesis state, entry {entry[:66]}: {who}")
    if found:
        sys.exit("REFUSED:\n" + "\n".join(found))
    print(f"no known key in {len(files)} files, the treasury and {len(top) - 1} state entries")


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit(__doc__)
    main(*sys.argv[1:])
