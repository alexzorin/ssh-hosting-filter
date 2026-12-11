"""Check feed freshness and print dataset membership for optional IPs."""
import argparse
import datetime as dt
import ipaddress as ip

from feed import MAX_FEED, download, validate


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("addresses", nargs="*")
    args = parser.parse_args()
    feed = validate(download(args.url, MAX_FEED), dt.datetime.now(dt.timezone.utc))
    print(feed["generated_at"])
    for text in args.addresses:
        address = ip.ip_address(text)
        key = f"ipv{address.version}"

        def contains(dataset):
            return any(ip.ip_address(lo) <= address <= ip.ip_address(hi)
                       for lo, hi in dataset[key])

        print(f"{address} hosting={contains(feed['hosting'])} AU={contains(feed['countries']['AU'])}")


if __name__ == "__main__":
    main()
