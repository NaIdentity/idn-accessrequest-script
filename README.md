# SailPoint ISC Access Request Utility

This utility reads a CSV file, resolves identities and access objects in SailPoint ISC, and then either:

- submits access requests, or
- performs a dry run that validates resolution without submitting requests

## What It Does

- Skips lines whose first non-whitespace character is `#`
- Treats the first non-comment row as the CSV header
- Fails immediately if required headers are missing
- Validates all data rows before processing
- Supports:
  - `GRANT_ACCESS`
  - `REVOKE_ACCESS`
- Supports access types:
  - `ACCESS_PROFILE`
  - `ROLE`
  - `ENTITLEMENT`
- Defaults blank `IdentityProperty` to `name`
- Accepts comma-separated values in `AssignTo`
- Uses bulk submit first for `GRANT_ACCESS`
- Falls back to individual grant requests if bulk grant fails
- Uses individual requests for `REVOKE_ACCESS`
- Adds a revoke comment per item
- Writes row-level results to an output CSV
- Can write detailed HTTP request/response logs to a file

## Files

- `main.py` - CLI entry point and request orchestration
- `sailpoint_client.py` - SailPoint API client and HTTP logging
- `validator.py` - header and row validation helpers
- `config.properties` - local runtime configuration
- `sample_input.csv` - sample input

## Run

Basic run:

```bash
python main.py --input sample_input.csv --config config.properties
```

Verbose run:

```bash
python main.py --input sample_input.csv --config config.properties --verbose
```

Verbose run with HTTP request/response logging:

```bash
python main.py --input sample_input.csv --config config.properties --verbose --http-log-file sailpoint_http.log
```

## CLI Options

- `--input` - input CSV file path
- `--config` - configuration file path
- `--verbose` - prints progress such as row processing and first successful SailPoint connection
- `--http-log-file` - writes HTTP request/response details to the specified log file

## CSV Format

Required headers:

- `RequestType`
- `AccessType`
- `AccessName`
- `IdentityProperty`
- `AssignTo`

Optional header:

- `Comment`

`Comment` is mainly used for `REVOKE_ACCESS`. If it is blank or omitted, the script sends a default comment:

```text
Access revoked via automation request.
```

### Important CSV Note

Because `AssignTo` itself contains comma-separated identity values, any row with multiple values in `AssignTo` must quote that field.

Correct examples:

```csv
RequestType,AccessType,AccessName,IdentityProperty,AssignTo,Comment
GRANT_ACCESS,ACCESS_PROFILE,Finance AP,,"jdoe,asmith",
REVOKE_ACCESS,ROLE,Privileged Role,email,"john.doe@example.com,jane.doe@example.com",Access no longer required
```

## Identity Resolution

Identity lookup uses:

```text
POST /v3/search
```

with a payload like:

```json
{
  "indices": ["identities"],
  "query": {
    "query": "email:\"user@example.com\""
  }
}
```

If `IdentityProperty` is blank, the script uses `default_identity_property` from `config.properties`.

For `email` and `mail`, the script also retries using a lowercase value if the original casing does not resolve.

## Access Resolution

Access lookup uses:

- `ROLE` -> `GET /v3/roles`
- `ACCESS_PROFILE` -> `GET /v3/access-profiles`
- `ENTITLEMENT` -> `GET /v2026/entitlements`

Entitlement lookup also sends:

```text
X-SailPoint-Experimental: true
```

## Configuration

Example:

```ini
[sailpoint]
base_url=https://your-tenant.api.identitynow.com
oauth_token=YOUR_TOKEN_HERE
request_timeout=30

[app]
dry_run=true
default_identity_property=name
output_file=results.csv
```

Important properties:

- `base_url`
- `oauth_token`
- `request_timeout`
- `dry_run`
- `default_identity_property`
- `output_file`

The script fails immediately if:

- `base_url` is blank
- `oauth_token` is blank
- sample placeholder values are still present

## Dry Run Behavior

When `dry_run=true`:

- identities are still resolved
- access names are still resolved
- access requests are not submitted
- results are written to the output CSV

This is useful for validating:

- input formatting
- header correctness
- identity resolution
- access resolution

If any rows fail resolution, the CLI exits with a non-zero exit code and points you to the output CSV.

## Verbose Logging

With `--verbose`, the script prints:

- which row is being processed
- when the first successful SailPoint API connection is established
- dry-run completion
- final completion summary

## HTTP Logging

With `--http-log-file`, the script writes:

- request method and URL
- request headers
- request body
- response status
- response headers
- response body

The `Authorization` header is redacted in the log file.

## Output CSV

The script writes a row-level results CSV. Depending on the request type and outcome, it can include:

- `row`
- `status`
- `request_mode`
- `request_type`
- `access_type`
- `access_name`
- `access_id`
- `identity_property`
- `assign_to`
- `comment`
- `requested_identity`
- `identity`
- `resolved_identity_ids`
- `error`
- `detail`

This makes it easier to see:

- which access was targeted
- which identity was targeted
- whether the row succeeded, failed, or was only dry-run validated

## Error Handling

- Header issues fail the program immediately
- Row validation issues are aggregated and shown together
- Resolution and request failures are written per row to the output CSV
- For API errors with structured SailPoint responses, the script prefers the `en-US` message text when available

Example extracted error:

```text
Identity "Lilly Williams (53992cde7c994bf2a120543222b59a2a)" does not have the following access item(s) assigned: AD Group Form Interactive Role (cafd7b30246f49cd9f19a8131c7be3f2).
```

## Notes

- `REVOKE_ACCESS` sends one request per identity
- `GRANT_ACCESS` attempts bulk submission first
- If bulk grant fails, the script retries one identity at a time
