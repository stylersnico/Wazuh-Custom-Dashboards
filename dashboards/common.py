"""Shared helpers: build Wazuh dashboard saved objects (visualizations, saved
searches, dashboards) as an OpenSearch _bulk body for the .kibana index.

Every panel is declared twice on purpose:
  - the KQL query the dashboard runs (what you see in the UI);
  - an equivalent OpenSearch DSL filter, only used by check-panels.sh to prove
    that the panel has data on this server (the dashboard never uses it).

Every object ID starts with "wcd-", so install/uninstall never touch anything
else (Wazuh's own dashboards, or the ones you made in the UI).

A dashboard script imports this module, declares its panels, then calls main():
    python3 dashboards/web_attacks.py            -> _bulk body (install)
    python3 dashboards/web_attacks.py --ids      -> saved object IDs (uninstall)
    python3 dashboards/web_attacks.py --checks   -> panel checks as JSON
"""
import json
import sys
from datetime import datetime, timezone

# Index patterns shipped by Wazuh 4.14: their saved object ID equals the title.
ALERTS = "wazuh-alerts-*"
STATS = "wazuh-statistics-*"
MONITORING = "wazuh-monitoring-*"

PREFIX = "wcd-"
OSD = "2.19.6"  # Wazuh dashboard 4.14 is OpenSearch Dashboards 2.19

_objects = []   # (saved object _id, body)
_checks = []    # {"id", "title", "index", "filter"}


def _source(index, query):
    meta = {"query": {"query": query, "language": "kuery"}, "filter": [],
            "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    refs = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
             "type": "index-pattern", "id": index}]
    return json.dumps(meta), refs


def _check(oid, title, index, dsl, fields=()):
    """Remember the DSL equivalent of a panel, and the fields it aggregates on,
    for check-panels.sh (a text field there would fail the panel's shards)."""
    if dsl is not None:
        _checks.append({"id": oid, "title": title, "index": index, "filter": dsl,
                        "fields": sorted({f for f in fields if f})})


def vis(oid, title, vtype, params, aggs, query="", index=ALERTS, dsl=None, description=""):
    oid = PREFIX + oid
    meta, refs = _source(index, query)
    _objects.append((f"visualization:{oid}", {
        "type": "visualization",
        "visualization": {
            "title": title, "description": description, "version": 1, "uiStateJSON": "{}",
            "visState": json.dumps({"title": title, "type": vtype, "params": params, "aggs": aggs}),
            "kibanaSavedObjectMeta": {"searchSourceJSON": meta}},
        "references": refs,
        "migrationVersion": {"visualization": "7.10.0"}}))
    _check(oid, title, index, dsl, [a.get("params", {}).get("field") for a in aggs])
    return ("visualization", oid)


def search(oid, title, query, columns, index=ALERTS, dsl=None, description=""):
    oid = PREFIX + oid
    meta = json.dumps({"highlightAll": True, "version": True,
                       "query": {"query": query, "language": "kuery"}, "filter": [],
                       "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})
    _objects.append((f"search:{oid}", {
        "type": "search",
        "search": {"title": title, "description": description, "hits": 0, "columns": columns,
                   "sort": [["timestamp", "desc"]], "version": 1,
                   "kibanaSavedObjectMeta": {"searchSourceJSON": meta}},
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": index}],
        "migrationVersion": {"search": "7.9.3"}}))
    _check(oid, title, index, dsl)
    return ("search", oid)


# --- aggregation builders ------------------------------------------------------

def count(label=None):
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric",
            "params": {"customLabel": label} if label else {}}


def cardinality(field, label):
    return {"id": "1", "enabled": True, "type": "cardinality", "schema": "metric",
            "params": {"field": field, "customLabel": label}}


def max_of(field, label):
    return {"id": "1", "enabled": True, "type": "max", "schema": "metric",
            "params": {"field": field, "customLabel": label}}


def terms(aid, field, schema, size=10, label=None):
    p = {"field": field, "orderBy": "1", "order": "desc", "size": size,
         "otherBucket": False, "otherBucketLabel": "Other",
         "missingBucket": False, "missingBucketLabel": "Missing"}
    if label:
        p["customLabel"] = label
    return {"id": aid, "enabled": True, "type": "terms", "schema": schema, "params": p}


def filters(aid, schema, named_queries):
    """One bucket per (label, KQL query): e.g. attack classes or success/failure."""
    return {"id": aid, "enabled": True, "type": "filters", "schema": schema,
            "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": label}
                                   for label, q in named_queries]}}


def over_time(aid="2"):
    return {"id": aid, "enabled": True, "type": "date_histogram", "schema": "segment",
            "params": {"field": "timestamp", "useNormalizedOpenSearchInterval": True,
                       "scaleMetricValues": False, "interval": "auto", "drop_partials": False,
                       "min_doc_count": 1, "extended_bounds": {}}}


# --- visualization types -------------------------------------------------------

def markdown(oid, title, text):
    return vis(oid, title, "markdown",
               {"fontSize": 11, "openLinksInNewTab": False, "markdown": text}, [])


def metric(oid, title, query, agg=None, index=ALERTS, dsl=None, red_from=None):
    """Single number. red_from: turn the number red from that value up."""
    colored = red_from is not None
    ranges = [{"from": 0, "to": red_from}, {"from": red_from, "to": 10 ** 9}] if colored \
        else [{"from": 0, "to": 10 ** 9}]
    return vis(oid, title, "metric", {
        "addTooltip": True, "addLegend": False, "type": "metric",
        "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                   "metricColorMode": "Labels" if colored else "None", "colorsRange": ranges,
                   "labels": {"show": True}, "invertColors": False,
                   "style": {"bgFill": "#000", "bgColor": False, "labelColor": False,
                             "subText": "", "fontSize": 36}}},
        [agg or count()], query=query, index=index, dsl=dsl)


def table(oid, title, query, buckets, index=ALERTS, dsl=None, per_page=10, metric_agg=None):
    return vis(oid, title, "table", {
        "perPage": per_page, "showPartialRows": False, "showMetricsAtAllLevels": False,
        "showTotal": False, "totalFunc": "sum", "percentageCol": ""},
        [metric_agg or count()] + buckets, query=query, index=index, dsl=dsl)


def pie(oid, title, query, bucket, index=ALERTS, dsl=None, metric_agg=None):
    return vis(oid, title, "pie", {
        "type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
        "isDonut": True, "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}},
        [metric_agg or count(), bucket], query=query, index=index, dsl=dsl)


def bars_over_time(oid, title, query, split=None, index=ALERTS, dsl=None, metric_agg=None,
                   y_title="Events", mode="stacked", chart="histogram"):
    """Bars (or lines) over time, optionally split by a terms/filters bucket."""
    aggs = [metric_agg or count(), over_time("2")]
    if split:
        split = dict(split, id="3", schema="group")
        aggs.append(split)
    return vis(oid, title, chart, {
        "type": chart, "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom",
                          "show": True, "style": {}, "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value",
                       "position": "left", "show": True, "style": {},
                       "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                       "title": {"text": y_title}}],
        "seriesParams": [{"show": True, "type": "line" if chart == "line" else "histogram",
                          "mode": mode, "data": {"label": y_title, "id": "1"},
                          "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True,
                          "lineWidth": 2, "showCircles": True}],
        "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [],
        "addTimeMarker": False, "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"}},
        aggs, query=query, index=index, dsl=dsl)


# --- dashboard -----------------------------------------------------------------

def dashboard(did, title, description, layout, time_from="now-7d"):
    """layout: list of (panel, x, y, w, h) on the 48-column grid."""
    did = PREFIX + did
    panels, refs = [], []
    for i, ((ptype, pid), x, y, w, h) in enumerate(layout):
        panels.append({"embeddableConfig": {}, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                       "panelIndex": str(i), "version": OSD, "panelRefName": f"panel_{i}"})
        refs.append({"name": f"panel_{i}", "type": ptype, "id": pid})
    _objects.append((f"dashboard:{did}", {
        "type": "dashboard",
        "dashboard": {
            "title": title, "description": description, "hits": 0,
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "version": 1, "timeRestore": True, "timeFrom": time_from, "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 300000},
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                {"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": refs,
        "migrationVersion": {"dashboard": "7.9.3"}}))


# --- DSL shortcuts for the panel checks ---------------------------------------

def t(field, value):
    return {"term": {field: value}}


def ts(field, values):
    return {"terms": {field: list(values)}}


def exists(field):
    return {"exists": {"field": field}}


def any_of(*clauses):
    return {"bool": {"should": list(clauses), "minimum_should_match": 1}}


def none_of(*clauses):
    return {"bool": {"must_not": list(clauses)}}


def level_at_least(n):
    return {"range": {"rule.level": {"gte": n}}}


def main():
    if "--ids" in sys.argv:
        for oid, _ in _objects:
            print(oid)
    elif "--checks" in sys.argv:
        print(json.dumps(_checks))
    else:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        for oid, body in _objects:
            body["updated_at"] = now
            print(json.dumps({"index": {"_id": oid}}))
            print(json.dumps(body))
