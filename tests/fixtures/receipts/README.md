# receipts fixtures · canonical hash

Schema: `kara.lab-receipt/v1`.

`bundle_sha256` is the lowercase hex SHA-256 of the **canonical JSON** of the receipt
document **excluding the top-level `bundle_sha256` field**:

1. take the parsed JSON object and drop `bundle_sha256` (only at the top level);
2. serialize with UTF-8, sorted object keys, no whitespace between tokens:
   `json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)`;
3. hash the resulting bytes with SHA-256; the digest is the value of `bundle_sha256`.
4. Pretty-printing / indentation of the file itself is **not** part of the hash.

`valid-lab-receipt.json` has the real digest `4b5e2038…`; `invalid-real-receipt.json`
also has a matching digest but declares `data_nature="real_target"`, so it must be
rejected on data nature alone.
