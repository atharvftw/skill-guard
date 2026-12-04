import sys

def main():
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        text = fh.read()
    print(len(text.split()), len(text.splitlines()), len(text))

if __name__ == "__main__":
    main()
