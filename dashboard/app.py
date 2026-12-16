import os
import time

from dotenv import load_dotenv
import pandas as pd
import streamlit as st

import dashboard.api_client as _api_client
from dashboard.api_client import ApiError, ApiUnavailable, DashboardApiClient

load_dotenv()  # SERVICE_API_KEY / DASHBOARD_API_URL from .env; never overrides variables already set
st.set_page_config(page_title="Autonomous Web Healing", layout="wide")


def render_dashboard(client: DashboardApiClient) -> None:
    demo_mode = os.getenv("DEMO_MODE", "0") == "1"
    st.title("Autonomous Web Healing — Proposal Review Dashboard")
    if demo_mode:
        st.warning("Read-Only Demo Mode: approval, rejection, and rerun actions are disabled.")
    st.info(
        "Read-only repo policy: This tool never modifies your target repository. "
        "It generates verified proposal bundles that you review and apply yourself."
    )

    auto_refresh = st.sidebar.checkbox("Auto-refresh (every 10s)", value=False)

    try:
        stats = client.stats()
        incidents = client.list_incidents(limit=100)
    except ApiUnavailable as exc:
        st.error(f"Backend service is currently unavailable: {exc}")
        return
    except ApiError as exc:
        st.error(f"Failed to load data from service: {exc.detail}")
        return

    # --- Overview ---
    st.subheader("Overview")
    counts = stats.get("counts_by_status", {})
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Incidents", sum(counts.values()))
    c2.metric("Pending Approval", counts.get("PENDING_APPROVAL", 0))
    c3.metric("Verified Rate", f"{stats.get('verified_rate', 0.0) * 100:.0f}%")
    c4.metric("Approval Rate", f"{stats.get('approval_rate', 0.0) * 100:.0f}%")
    c5.metric(
        "Time to Ready (med / p90)",
        f"{stats.get('ready_latency_median_s', 0.0):.1f}s / {stats.get('ready_latency_p90_s', 0.0):.1f}s",
    )

    if counts:
        chart_df = pd.DataFrame(
            {"status": list(counts.keys()), "count": list(counts.values())}
        ).set_index("status")
        st.bar_chart(chart_df)

    # --- Queue ---
    st.subheader("Incident Queue")
    f1, f2, f3 = st.columns(3)
    statuses = ["ALL"] + sorted({i["status"] for i in incidents})
    severities = ["ALL"] + sorted({i["severity"] for i in incidents})
    categories = ["ALL"] + sorted({i["bug_category"] for i in incidents})

    sel_status = f1.selectbox("Filter Status", statuses)
    sel_sev = f2.selectbox("Filter Severity", severities)
    sel_cat = f3.selectbox("Filter Category", categories)

    filtered = [
        i
        for i in incidents
        if (sel_status == "ALL" or i["status"] == sel_status)
        and (sel_sev == "ALL" or i["severity"] == sel_sev)
        and (sel_cat == "ALL" or i["bug_category"] == sel_cat)
    ]

    if not filtered:
        st.write("No incidents match the current filters.")
        return

    queue_df = pd.DataFrame(
        [
            {
                "incident_id": i["incident_id"],
                "route": i["route"],
                "status": i["status"],
                "severity": i["severity"],
                "category": i["bug_category"],
                "occurrences": i.get("occurrence_count", 1),
                "created_at": i["created_at"],
            }
            for i in filtered
        ]
    )
    st.dataframe(queue_df, use_container_width=True, hide_index=True)

    # --- Detail ---
    st.subheader("Incident Detail")
    options = {f"{i['incident_id'][:8]} | {i['route']} ({i['status']})": i["incident_id"] for i in filtered}
    chosen_label = st.selectbox("Select Incident", list(options.keys()))
    selected_id = options[chosen_label]

    try:
        bundle = client.get_incident(selected_id)
        proposal = client.get_proposal(selected_id)
    except ApiUnavailable as exc:
        st.error(f"Service unavailable: {exc}")
        return
    except ApiError as exc:
        st.error(f"Error loading incident detail: {exc.detail}")
        return

    inc = bundle["incident"]
    diag = bundle.get("diagnosis")
    ver = bundle.get("verification")
    reviews = bundle.get("reviews", [])
    watch = bundle.get("watch")

    if watch and watch.get("state") in ("watching", "inconclusive"):
        min_reqs = bundle.get("monitor_min_requests", 20)
        win_mins = bundle.get("monitor_window_minutes", 15)
        st.info(
            f"Monitoring ({watch['state']}): {watch['successes_since']}/{min_reqs} "
            f"successful requests, {win_mins} min window"
        )

    if diag:
        st.markdown(f"**Root Cause** (confidence `{diag['confidence']:.2f}`, `{diag['provider_used']}`):")
        st.write(diag["root_cause"])
        st.markdown("**Reasoning:**")
        st.write(diag["reasoning"])

    if ver:
        st.markdown(
            f"**Verification:** `{ver['status']}` | "
            f"Isolation: `{ver.get('report', {}).get('isolation') or 'unknown'}` | "
            f"Regression red→green: `{ver.get('report', {}).get('regression_red_to_green', False)}` | "
            f"Fixed existing: `{ver.get('report', {}).get('fixed_existing_tests', [])}`"
        )
        if ver.get("diff"):
            st.code(ver["diff"], language="diff")
        checks = ver.get("report", {}).get("checks", [])
        if checks:
            st.write("Checks:", checks)

    if diag and diag.get("regression_test"):
        with st.expander("Generated Regression Test"):
            st.code(diag["regression_test"], language="python")

    # The API already formats traces (project frames, repo-relative paths, sanitized); the raw trace
    # is only available from the authenticated API with ?raw=1.
    trace = next(
        (ev.get("stack_trace") for ev in reversed(inc.get("evidence") or [])
         if isinstance(ev, dict) and ev.get("stack_trace")),
        None,
    )
    if trace:
        st.markdown("**Stack trace** (project frames; framework frames hidden):")
        st.code(trace, language="text")

    with st.expander("Evidence"):
        st.json(inc.get("evidence", []))

    if reviews:
        with st.expander("Review History"):
            st.json(reviews)

    # --- Proposal Bundle & Download Buttons ---
    if proposal:
        if proposal.get("applicable"):
            st.success(f"Still applies cleanly: {proposal.get('applicability_detail', '')}")
        else:
            st.warning(f"Applicability check: {proposal.get('applicability_detail', 'Cannot apply')}")

        short_id = selected_id[:8]
        bundle_path = proposal.get("proposal_dir") or f"proposals/{short_id}"
        st.code(
            f"git apply --check {bundle_path}/fix.patch\n"
            f"git apply {bundle_path}/fix.patch",
            language="bash",
        )
        d1, d2, d3 = st.columns(3)
        d1.download_button(
            "Download fix.patch",
            data=proposal["fix_patch"],
            file_name=f"fix_{short_id}.patch",
            mime="text/plain",
        )
        d2.download_button(
            "Download REPORT.md",
            data=proposal["report_md"],
            file_name=f"REPORT_{short_id}.md",
            mime="text/markdown",
        )
        if proposal.get("regression_test"):
            d3.download_button(
                "Download regression_test.py",
                data=proposal["regression_test"],
                file_name=f"test_heal_{short_id}.py",
                mime="text/x-python",
            )

    # --- Actions ---
    if not demo_mode and inc["status"] == "PENDING_APPROVAL":
        reviewer = st.text_input("Reviewer", value="human")
        col_a, col_r = st.columns(2)
        if col_a.button("Approve"):
            try:
                client.approve(selected_id, reviewer=reviewer)
                st.success("Approved (decision recorded; repository unchanged).")
            except (ApiUnavailable, ApiError) as exc:
                st.error(str(exc))

        reason = col_r.text_input("Rejection reason (3-1000 chars)")
        if col_r.button("Reject"):
            if len(reason.strip()) < 3:
                st.error("Rejection reason must be at least 3 characters.")
            else:
                try:
                    client.reject(selected_id, reason=reason.strip(), reviewer=reviewer)
                    st.success("Rejected (decision recorded).")
                except (ApiUnavailable, ApiError) as exc:
                    st.error(str(exc))

    elif not demo_mode and inc["status"] == "NEEDS_ATTENTION":
        if st.button("Rerun Pipeline"):
            try:
                client.rerun(selected_id)
                st.success("Incident re-queued for diagnosis and verification.")
            except (ApiUnavailable, ApiError) as exc:
                st.error(str(exc))

    if auto_refresh:
        time.sleep(10)
        st.rerun()


render_dashboard(_api_client.DashboardApiClient())
