# November sales recap — data-grounded edition

Every number in this recap must reproduce from `sales.csv` and
`events.jsonl`. Snapshot taken 2026-11-30; the tool of record is
recount v1.0.0.

The November export holds 24 orders. Combined unit volume came to 412
units, with a median order size of 10 units. The largest single order
was 50 units and the smallest was 3 units.

Revenue totaled $66,828 across the month, a mean of $2,784.50 per
order. The spread ran from a floor of 147 to a ceiling of 17,450.

By region: EMEA logged 8 orders worth 6,174, APAC logged 8 orders
worth 22,962, and AMER logged 8 orders worth 37,692. Unit volume split
126 for EMEA, 178 for APAC and 108 for AMER.

By tier: each of the three tiers — Standard, Pro and Enterprise — held
8 orders, so each tier made up 33.33% of the book.

From the event log: 30 events were recorded. Median latency was 310 ms
and peak latency hit 910 ms; total busy time reached 10,711 ms.
Checkout flows accounted for 10 events (33.33% of traffic), while the
mobile agent produced 14 events. 16 events completed without retries.
