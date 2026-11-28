"""Real-shaped connected-app read results, as the Composio tools return them.

Every builder returns the raw JSON *string* the transform hook receives
(``{"data": ..., "successful": true, "error": null}``).  The shapes follow
the providers' own response formats:

* QuickBooks Online report / query responses (``Rows.Row[].Rows.Row[].ColData[]``)
* Gmail ``fetch_emails`` (message -> payload -> parts -> body, long HTML bodies)
* Google Ads ``searchStream`` rows (campaign / adGroupAd.ad.responsiveSearchAd.headlines[])
* Meta Marketing API insights (``data[].actions[]``, ``cost_per_action_type[]``)

The data is invented; only the nesting, key names, value types and sizes are real.
"""
import base64
import json


def _envelope(data):
    return json.dumps({"data": data, "successful": True, "error": None})


# --------------------------------------------------------------------------- #
# QuickBooks
# --------------------------------------------------------------------------- #


def _col(value, ident=None):
    cell = {"value": value}
    if ident is not None:
        cell["id"] = ident
    return cell


def quickbooks_ar_aging_detail(sections=5, rows_per_section=10):
    """AgedReceivableDetail: Section -> Rows.Row[] -> ColData[]  (50 rows)."""
    columns = ["Date", "Transaction Type", "Num", "Customer", "Due Date", "Amount", "Open Balance"]
    sections_out = []
    row_no = 0
    for s in range(sections):
        bucket = ["Current", "1 - 30", "31 - 60", "61 - 90", "91 and over"][s % 5]
        data_rows = []
        for _ in range(rows_per_section):
            row_no += 1
            data_rows.append(
                {
                    "type": "Data",
                    "ColData": [
                        _col(f"2026-10-{(row_no % 28) + 1:02d}"),
                        _col("Invoice", str(1000 + row_no)),
                        _col(f"INV-{2000 + row_no}", str(1000 + row_no)),
                        _col(f"Customer {row_no} LLC", str(300 + row_no)),
                        _col(f"2026-11-{(row_no % 28) + 1:02d}"),
                        _col(f"{1234.56 + row_no:.2f}"),
                        _col(f"{1234.56 + row_no:.2f}"),
                    ],
                }
            )
        sections_out.append(
            {
                "type": "Section",
                "group": bucket,
                "Header": {"ColData": [_col(bucket), _col(""), _col(""), _col(""), _col(""), _col(""), _col("")]},
                "Rows": {"Row": data_rows},
                "Summary": {"ColData": [_col(f"Total for {bucket}"), _col(""), _col(""), _col(""), _col(""), _col("12345.60"), _col("12345.60")]},
            }
        )
    return _envelope(
        {
            "Header": {
                "Time": "2026-11-28T09:15:02-08:00",
                "ReportName": "AgedReceivableDetail",
                "ReportBasis": "Accrual",
                "StartPeriod": "2026-11-28",
                "EndPeriod": "2026-11-28",
                "Currency": "USD",
                "Option": [{"Name": "report_date", "Value": "2026-11-28"}, {"Name": "NoReportData", "Value": "false"}],
            },
            "Columns": {
                "Column": [
                    {"ColTitle": title, "ColType": "String", "MetaData": [{"Name": "ColKey", "Value": title.lower().replace(" ", "_")}]}
                    for title in columns
                ]
            },
            "Rows": {"Row": sections_out},
        }
    )


def quickbooks_bills_query(count=40, bill_payments=True):
    """QUERY response: QueryResponse.Bill[] with Line[].AccountBasedExpenseLineDetail."""
    bills = []
    for i in range(count):
        bills.append(
            {
                "Id": str(500 + i),
                "SyncToken": "0",
                "MetaData": {"CreateTime": "2026-10-01T10:00:00-07:00", "LastUpdatedTime": "2026-10-02T10:00:00-07:00"},
                "TxnDate": "2026-10-01",
                "DueDate": "2026-11-0%d" % (i % 9 + 1),
                "TotalAmt": 410.0 + i,
                "Balance": 410.0 + i,
                "VendorRef": {"value": str(70 + i), "name": f"Vendor {i} Supply Co."},
                "APAccountRef": {"value": "33", "name": "Accounts Payable (A/P)"},
                "CurrencyRef": {"value": "USD", "name": "United States Dollar"},
                "Line": [
                    {
                        "Id": "1",
                        "Amount": 410.0 + i,
                        "DetailType": "AccountBasedExpenseLineDetail",
                        "Description": "Monthly service, contractor invoice for October",
                        "AccountBasedExpenseLineDetail": {
                            "AccountRef": {"value": "64", "name": "Contract labor"},
                            "BillableStatus": "NotBillable",
                            "TaxCodeRef": {"value": "NON"},
                        },
                    }
                ],
            }
        )
    response = {"Bill": bills, "startPosition": 1, "maxResults": count, "totalCount": count}
    if bill_payments:
        response["BillPayment"] = [
            {
                "Id": str(900 + i),
                "TotalAmt": 410.0 + i,
                "PayType": "Check",
                "VendorRef": {"value": str(70 + i), "name": f"Vendor {i} Supply Co."},
                "Line": [{"Amount": 410.0 + i, "LinkedTxn": [{"TxnId": str(500 + i), "TxnType": "Bill"}]}],
            }
            for i in range(10)
        ]
    return _envelope({"QueryResponse": response, "time": "2026-11-28T09:15:02.000-08:00"})


# --------------------------------------------------------------------------- #
# Gmail
# --------------------------------------------------------------------------- #

_RECEIPT_PARAGRAPH = (
    "Thanks for your order. Your receipt for invoice {n} is below. Items shipped to the address on file. "
    "If you did not authorize this purchase, please contact support within 30 days. Order total $%d.%02d. "
)


def _b64(text):
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii")


def gmail_messages(count=20, body_chars=120_000, plain_only=False):
    """fetch_emails: messages[] -> payload.parts[] -> body.data, with a long text/HTML body each."""
    messages = []
    for i in range(count):
        paragraph = _RECEIPT_PARAGRAPH.format(n=7000 + i) % (40 + i, i)
        text_body = (paragraph * (body_chars // len(paragraph) + 1))[:body_chars]
        html_body = "<html><body><table><tr><td>" + text_body.replace(". ", ".</td></tr><tr><td>") + "</td></tr></table></body></html>"
        message = {
            "messageId": f"18c{i:04x}ab12",
            "threadId": f"18c{i:04x}aa00",
            "labelIds": ["INBOX", "CATEGORY_UPDATES"],
            "sender": f"Billing <billing{i}@vendor{i}.example.com>",
            "to": "owner@example.com",
            "subject": f"Your receipt from Vendor {i} (#{7000 + i})",
            "messageTimestamp": "2026-11-27T14:%02d:00Z" % (i % 60),
            "messageText": text_body,
            "attachmentList": [],
            "payload": {
                "mimeType": "multipart/alternative",
                "headers": [
                    {"name": "From", "value": f"Billing <billing{i}@vendor{i}.example.com>"},
                    {"name": "Subject", "value": f"Your receipt from Vendor {i} (#{7000 + i})"},
                    {"name": "Date", "value": "Fri, 27 Nov 2026 14:00:00 +0000"},
                ],
                "parts": [
                    {"partId": "0", "mimeType": "text/plain", "body": {"size": len(text_body), "data": _b64(text_body)}},
                ]
                + (
                    []
                    if plain_only
                    else [{"partId": "1", "mimeType": "text/html", "body": {"size": len(html_body), "data": _b64(html_body)}}]
                ),
            },
        }
        messages.append(message)
    return _envelope({"messages": messages, "nextPageToken": "09876543210", "resultSizeEstimate": count})


# --------------------------------------------------------------------------- #
# Ads
# --------------------------------------------------------------------------- #


def google_ads_search_rows(count=60):
    """searchStream rows: campaign / adGroup / adGroupAd.ad.responsiveSearchAd.headlines[] / metrics."""
    rows = []
    for i in range(count):
        rows.append(
            {
                "campaign": {
                    "resourceName": f"customers/1234567890/campaigns/{2000 + i}",
                    "id": str(2000 + i),
                    "name": f"Spring promo {i}",
                    "status": "ENABLED",
                    "advertisingChannelType": "SEARCH",
                    "biddingStrategyType": "MAXIMIZE_CONVERSIONS",
                },
                "adGroup": {"resourceName": f"customers/1234567890/adGroups/{3000 + i}", "name": f"Ad group {i}", "status": "ENABLED"},
                "adGroupAd": {
                    "resourceName": f"customers/1234567890/adGroupAds/{3000 + i}~{4000 + i}",
                    "status": "ENABLED",
                    "ad": {
                        "id": str(4000 + i),
                        "finalUrls": [f"https://example.com/offers/{i}?utm_source=google"],
                        "responsiveSearchAd": {
                            "headlines": [
                                {"text": f"Fast local service {i}", "pinnedField": "HEADLINE_1"},
                                {"text": "Book online in minutes"},
                                {"text": "Free estimates this week"},
                            ],
                            "descriptions": [
                                {"text": "Licensed and insured. Same-day appointments available."},
                                {"text": "Call now or request a quote online."},
                            ],
                            "path1": "service",
                        },
                    },
                },
                "metrics": {
                    "impressions": str(1200 + i),
                    "clicks": str(30 + i),
                    "costMicros": str(25_000_000 + i * 10_000),
                    "averageCpc": 830_000.0 + i,
                    "conversions": 2.0,
                },
                "segments": {"date": "2026-11-27"},
            }
        )
    return _envelope({"results": rows, "fieldMask": "campaign.id,campaign.name,metrics.clicks,metrics.costMicros"})


def meta_ads_insights(count=40):
    """Marketing API insights: data[] -> actions[] / cost_per_action_type[] / ads.data[].creative."""
    rows = []
    for i in range(count):
        rows.append(
            {
                "campaign_id": str(6000 + i),
                "campaign_name": f"Retargeting {i}",
                "spend": "25.00",
                "clicks": str(41 + i),
                "cpc": "0.61",
                "impressions": str(3100 + i),
                "actions": [
                    {"action_type": "link_click", "value": str(41 + i)},
                    {"action_type": "offsite_conversion.fb_pixel_purchase", "value": "3"},
                ],
                "cost_per_action_type": [{"action_type": "link_click", "value": "0.61"}],
                "ads": {
                    "data": [
                        {
                            "id": str(7000 + i),
                            "creative": {
                                "title": "Spring cleaning special",
                                "body": "Book this week and save 15 percent on your first visit.",
                                "object_story_spec": {
                                    "link_data": {"link": f"https://example.com/spring/{i}", "call_to_action": {"type": "BOOK_TRAVEL"}}
                                },
                            },
                        }
                    ]
                },
                "date_start": "2026-11-27",
                "date_stop": "2026-11-27",
            }
        )
    return _envelope({"data": rows, "paging": {"cursors": {"before": "MAZDZD", "after": "MjQZD"}}})
