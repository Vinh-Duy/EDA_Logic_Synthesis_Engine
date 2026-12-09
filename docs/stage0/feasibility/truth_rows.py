"""Stage 0 only. Rows hand-tabulated in binary (a,b,c) order; no netlist reader."""
import argparse
import itertools

GOLD = ("0101", "0101", "0001", "0001", "0101", "1101", "1001", "1001")
MUTANT = ("0101", "0101", "0001", "0001", "0101", "1101", "1001", "1011")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bits", nargs="?", choices=["".join(p) for p in itertools.product("01", repeat=3)])
    args = parser.parse_args()
    if args.bits is None:
        for index, (a, b, c) in enumerate(itertools.product((0, 1), repeat=3)):
            expected = f"{int(bool(a and (b or c)))}{1-b}01"
            if GOLD[index] != expected:
                raise ValueError(f"gold row {index} disagrees with the design equation")
        if [i for i in range(8) if GOLD[i] != MUTANT[i]] != [7]:
            raise ValueError("unexpected difference set")
        print("Eight reference rows checked. Only input 111 distinguishes the mutant.")
        return
    i = int(args.bits, 2)
    differing = [j for j in range(4) if GOLD[i][j] != MUTANT[i][j]]
    print(f"inputs(p0,p1,p2)={args.bits} gold={GOLD[i]} mutant={MUTANT[i]} differing outputs={differing}")
    if differing != [2]:
        raise ValueError("witness failed independent replay")


if __name__ == "__main__":
    main()
