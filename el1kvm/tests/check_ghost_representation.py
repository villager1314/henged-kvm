#!/usr/bin/env python3
"""Finite representation checks only. No KVM, real descriptors or host addresses."""
from itertools import product


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def main():
    # A fixed resource generation, full logical attributes retained.
    layouts = list(product(range(4), repeat=3))
    unique = collisions = 0
    for pages in layouts:
        inverse = {p: i for i, p in enumerate(pages)}
        logical = list(product(range(3), range(4)))
        encoded = [(pages[i], attr) for i, attr in logical]
        decodable = all((inverse[p], attr) == d for d, (p, attr) in zip(logical, encoded))
        require(decodable == (len(inverse) == 3), 'inverse criterion')
        if decodable:
            unique += 1
        else:
            collisions += 1
    require((unique, collisions) == (24, 40), 'layout enumeration')
    print(f'PASS fixed generation: {unique} reversible layouts, {collisions} ambiguous')

    # Distinct guest attributes collapsed by a single execution policy.
    original = [(2, sw) for sw in range(16)]
    execution = {(page, 'fixed') for page, sw in original}
    require(len(execution) == 1 and len(original) == 16, 'attribute projection')
    print('PASS erasing four independent bits: 16 originals per output')

    # One linear 2 MiB block, for the 4 KiB profile, must preserve offsets.
    def one_block(pages):
        return len(pages) == 512 and pages[0] % 512 == 0 and all(
            p == pages[0] + i for i, p in enumerate(pages))
    linear = list(range(512, 1024))
    swapped = linear.copy()
    swapped[1], swapped[2] = swapped[2], swapped[1]
    require(one_block(linear) and not one_block(swapped) and not one_block(range(1, 513)),
            'block address representability')
    print('PASS aligned linear block representable; swapped and misaligned layouts rejected')

    # The same backing index can mean two different logical pages across epochs.
    epochs = [(0, 1), (1, 0), (0, 1)]
    require([e.index(0) for e in epochs] == [0, 1, 0], 'generation ambiguity')
    print('PASS A/B/A: backing 0 decodes to 0/1/0; equality does not prove freshness')


if __name__ == '__main__':
    main()
