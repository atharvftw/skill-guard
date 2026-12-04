import sys
import yaml

def main():
    path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.load(fh, Loader=yaml.SafeLoader)
    print(data, old, new)

if __name__ == "__main__":
    main()
