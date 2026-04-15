import argparse
import configparser
import csv
import logging
import sys
from typing import Any

import requests

from sailpoint_client import SailPointClient
from validator import ValidationError, normalize_record, validate_headers, validate_record

DEFAULT_REVOKE_COMMENT = "Access revoked via automation request."
REQUIRED_HEADERS = ["RequestType", "AccessType", "AccessName", "IdentityProperty", "AssignTo"]
OUTPUT_FIELD_ORDER = [
    "row",
    "status",
    "request_mode",
    "request_type",
    "access_type",
    "access_name",
    "access_id",
    "identity_property",
    "assign_to",
    "comment",
    "requested_identity",
    "identity",
    "resolved_identity_ids",
    "error",
    "detail",
]

# ----------------------------
# CONFIG LOADER
# ----------------------------

def load_config(path: str) -> dict[str, Any]:
    config = configparser.ConfigParser()
    config.read(path)

    return {
        "base_url": config["sailpoint"]["base_url"].rstrip("/"),
        "token": config["sailpoint"]["oauth_token"],
        "timeout": int(config["sailpoint"].get("request_timeout", 30)),
        "dry_run": config["app"].getboolean("dry_run", True),
        "default_identity_property": config["app"].get("default_identity_property", "name"),
        "output_file": config["app"].get("output_file", "results.csv"),
    }


def validate_config(config: dict[str, Any]) -> None:
    base_url = config["base_url"].strip()
    token = config["token"].strip()

    if not base_url:
        raise ValidationError("Config error: sailpoint.base_url is required.")
    if "your-tenant" in base_url:
        raise ValidationError("Config error: sailpoint.base_url is still using the sample tenant URL.")
    if not token:
        raise ValidationError("Config error: sailpoint.oauth_token is required.")
    if token == "YOUR_TOKEN_HERE":
        raise ValidationError("Config error: sailpoint.oauth_token is still using the sample token placeholder.")


def read_csv_rows(path: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    headers: list[str] | None = None

    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle)

        for row in reader:
            if not row or row[0].strip().startswith("#"):
                continue

            if headers is None:
                headers = [header.strip() for header in row]
                if not headers:
                    raise ValidationError("CSV header row is empty.")
                validate_headers(headers, REQUIRED_HEADERS)
                continue

            rows.append(dict(zip(headers, row)))

    if headers is None:
        raise ValidationError("CSV file does not contain a header row.")

    return rows


def normalize_and_validate_rows(
    rows: list[dict[str, str]],
    default_identity_property: str,
) -> list[dict[str, str]]:
    normalized_rows: list[dict[str, str]] = []
    errors: list[str] = []

    for index, row in enumerate(rows, start=1):
        normalized_row = normalize_record(row)
        try:
            validate_record(normalized_row, default_identity_property)
            normalized_rows.append(normalized_row)
        except ValidationError as error:
            errors.append(f"row {index}: {error}")

    if errors:
        raise ValidationError("Input validation failed:\n" + "\n".join(errors))

    return normalized_rows


def format_cli_error(error: Exception) -> str:
    if isinstance(error, (ValueError, ValidationError)):
        return str(error)

    if isinstance(error, requests.exceptions.RequestException):
        request = getattr(error, "request", None)
        url = getattr(request, "url", None)
        if url:
            return f"Request failed while calling {url}"
        return "Request failed while calling SailPoint API"

    return str(error)


def extract_api_error_message(error: Exception) -> str:
    response = getattr(error, "response", None)
    if response is None:
        return str(error)

    try:
        response_json = response.json()
    except ValueError:
        return str(error)

    messages = response_json.get("messages", [])
    if isinstance(messages, list):
        for locale in ("en-US", "und"):
            for message in messages:
                if isinstance(message, dict) and message.get("locale") == locale and message.get("text"):
                    return str(message["text"])

        for message in messages:
            if isinstance(message, dict) and message.get("text"):
                return str(message["text"])

    return str(error)


def resolve_row_targets(
    client: SailPointClient,
    row: dict[str, str],
    identity_property: str,
    identities: list[str],
) -> tuple[list[str], str | None, list[str]]:
    identity_ids: list[str] = []
    resolution_errors: list[str] = []

    for identity in identities:
        try:
            identity_id = client.search_identity(identity, identity_property)
            identity_ids.append(identity_id)
        except Exception as error:
            resolution_errors.append(f"Identity '{identity}': {error}")

    access_id = None
    try:
        access_id = client.search_access(row["AccessType"], row["AccessName"])
    except Exception as error:
        resolution_errors.append(f"Access '{row['AccessName']}' ({row['AccessType']}): {error}")

    return identity_ids, access_id, resolution_errors


def build_result_row(
    *,
    status: str,
    request_type: str | None = None,
    request_mode: str | None = None,
    access_type: str | None = None,
    access_name: str | None = None,
    access_id: str | None = None,
    identity_property: str | None = None,
    assign_to: str | None = None,
    comment: str | None = None,
    requested_identity: str | None = None,
    identity: str | None = None,
    resolved_identity_ids: str | None = None,
    error: str | None = None,
    detail: Any | None = None,
) -> dict[str, Any]:
    row = {"status": status}
    optional_values = {
        "request_mode": request_mode,
        "request_type": request_type,
        "access_type": access_type,
        "access_name": access_name,
        "access_id": access_id,
        "identity_property": identity_property,
        "assign_to": assign_to,
        "comment": comment,
        "requested_identity": requested_identity,
        "identity": identity,
        "resolved_identity_ids": resolved_identity_ids,
        "error": error,
        "detail": detail,
    }

    for key, value in optional_values.items():
        if value is not None:
            row[key] = value

    return row


def build_base_result(
    row: dict[str, str],
    access_id: str,
    identity_property: str,
    assign_to: str,
    comment: str,
) -> dict[str, str]:
    return {
        "request_type": row["RequestType"],
        "access_type": row["AccessType"],
        "access_name": row["AccessName"],
        "access_id": access_id,
        "identity_property": identity_property,
        "assign_to": assign_to,
        "comment": comment if row["RequestType"] == "REVOKE_ACCESS" else "",
    }


def build_grant_payload(identity_ids: list[str], access_type: str, access_id: str) -> dict[str, Any]:
    return {
        "requestedFor": identity_ids,
        "requestType": "GRANT_ACCESS",
        "requestedItems": [{"type": access_type, "id": access_id}],
    }


def build_revoke_payload(identity_id: str, access_type: str, access_id: str, comment: str) -> dict[str, Any]:
    return {
        "requestedFor": [identity_id],
        "requestType": "REVOKE_ACCESS",
        "requestedItems": [{"type": access_type, "id": access_id, "comment": comment}],
    }


def process_grant_row(
    client: SailPointClient,
    config: dict[str, Any],
    row: dict[str, str],
    identity_ids: list[str],
    access_id: str,
    identity_pairs: list[tuple[str, str]],
    base_result: dict[str, str],
) -> list[dict[str, Any]]:
    payload = build_grant_payload(identity_ids, row["AccessType"], access_id)

    if config["dry_run"]:
        return [build_result_row(
            status="DRY_RUN",
            request_mode="BULK",
            resolved_identity_ids=",".join(identity_ids),
            detail=payload,
            **base_result,
        )]

    try:
        client.submit_request(payload)
        return [
            build_result_row(
                status="SUCCESS",
                request_mode="BULK",
                requested_identity=identity_value,
                identity=identity_id,
                detail="Bulk success",
                **base_result,
            )
            for identity_value, identity_id in identity_pairs
        ]
    except Exception:
        results: list[dict[str, Any]] = []

        for identity_value, identity_id in identity_pairs:
            single_payload = build_grant_payload([identity_id], row["AccessType"], access_id)
            try:
                client.submit_request(single_payload)
                results.append(build_result_row(
                    status="SUCCESS",
                    request_mode="INDIVIDUAL_FALLBACK",
                    requested_identity=identity_value,
                    identity=identity_id,
                    detail="Individual fallback success",
                    **base_result,
                ))
            except Exception as error:
                results.append(build_result_row(
                    status="FAILED",
                    request_mode="INDIVIDUAL_FALLBACK",
                    requested_identity=identity_value,
                    identity=identity_id,
                    error=extract_api_error_message(error),
                    **base_result,
                ))

        return results


def process_revoke_row(
    client: SailPointClient,
    config: dict[str, Any],
    row: dict[str, str],
    access_id: str,
    identity_pairs: list[tuple[str, str]],
    comment: str,
    base_result: dict[str, str],
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    for identity_value, identity_id in identity_pairs:
        payload = build_revoke_payload(identity_id, row["AccessType"], access_id, comment)

        if config["dry_run"]:
            results.append(build_result_row(
                status="DRY_RUN",
                request_mode="INDIVIDUAL",
                requested_identity=identity_value,
                identity=identity_id,
                detail=payload,
                **base_result,
            ))
            continue

        try:
            client.submit_request(payload)
            results.append(build_result_row(
                status="SUCCESS",
                request_mode="INDIVIDUAL",
                requested_identity=identity_value,
                identity=identity_id,
                detail="Request submitted successfully",
                **base_result,
            ))
        except Exception as error:
            results.append(build_result_row(
                status="FAILED",
                request_mode="INDIVIDUAL",
                requested_identity=identity_value,
                identity=identity_id,
                error=extract_api_error_message(error),
                **base_result,
            ))

    return results


def process_row(client: SailPointClient, config: dict[str, Any], row: dict[str, str]) -> list[dict[str, Any]]:
    try:
        identity_property = row.get("IdentityProperty", "") or config["default_identity_property"]
        comment = row.get("Comment", "").strip() or DEFAULT_REVOKE_COMMENT
        identities = [identity.strip() for identity in row["AssignTo"].split(",") if identity.strip()]
        joined_identities = ",".join(identities)

        identity_ids, access_id, resolution_errors = resolve_row_targets(
            client,
            row,
            identity_property,
            identities,
        )

        if resolution_errors or access_id is None:
            return [build_result_row(
                status="FAILED",
                request_type=row["RequestType"],
                access_type=row["AccessType"],
                access_name=row["AccessName"],
                identity_property=identity_property,
                assign_to=joined_identities,
                comment=comment if row["RequestType"] == "REVOKE_ACCESS" else "",
                error=" | ".join(resolution_errors),
            )]

        identity_pairs = list(zip(identities, identity_ids))
        base_result = build_base_result(row, access_id, identity_property, joined_identities, comment)

        if row["RequestType"] == "GRANT_ACCESS":
            return process_grant_row(client, config, row, identity_ids, access_id, identity_pairs, base_result)

        return process_revoke_row(client, config, row, access_id, identity_pairs, comment, base_result)
    except Exception as error:
        return [{"status": "FAILED", "error": str(error)}]


def build_output_fieldnames(rows: list[dict[str, Any]]) -> list[str]:
    seen = set()
    fieldnames: list[str] = []

    for name in OUTPUT_FIELD_ORDER:
        if any(name in row for row in rows):
            fieldnames.append(name)
            seen.add(name)

    for row in rows:
        for name in row.keys():
            if name not in seen:
                fieldnames.append(name)
                seen.add(name)

    return fieldnames


def write_results(output_file: str, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return

    fieldnames = build_output_fieldnames(rows)
    with open(output_file, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def configure_http_logger(log_file_path: str) -> logging.Logger:
    logger = logging.getLogger("sailpoint_http")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    file_handler = logging.FileHandler(log_file_path, mode="w", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s\n"))
    logger.addHandler(file_handler)
    return logger


# ----------------------------
# MAIN
# ----------------------------

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--http-log-file")
    parser.add_argument("--no-verify", action="store_true", help="Disable SSL certificate verification for SailPoint API calls.")

    args = parser.parse_args()

    try:
        config = load_config(args.config)
        if args.no_verify:
            config["verify_ssl"] = False
        validate_config(config)
        http_logger = configure_http_logger(args.http_log_file) if args.http_log_file else None
        client = SailPointClient(config, verbose=args.verbose, http_logger=http_logger)

        raw_rows = read_csv_rows(args.input)
        rows = normalize_and_validate_rows(raw_rows, config["default_identity_property"])

        all_results: list[dict[str, Any]] = []

        for idx, row in enumerate(rows, start=1):
            if args.verbose:
                print(f"Processing row {idx}...")
            for result in process_row(client, config, row):
                result["row"] = idx
                all_results.append(result)

        write_results(config["output_file"], all_results)

        failed_count = sum(1 for row in all_results if row.get("status") == "FAILED")
        if failed_count:
            print(
                f"Resolution/request checks completed with {failed_count} failed row(s). "
                f"See {config['output_file']} for details.",
                file=sys.stderr
            )
            return 1

        if config["dry_run"]:
            print("Dry run completed.")

        print("Processing complete.")
        if args.http_log_file:
            print(f"HTTP log written to {args.http_log_file}.")
        return 0
    except Exception as error:
        print(f"Error: {format_cli_error(error)}", file=sys.stderr)
        if args.http_log_file:
            print(f"HTTP log written to {args.http_log_file}.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
