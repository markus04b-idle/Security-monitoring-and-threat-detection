# Sentinel SOC dashboard

A responsive security operations dashboard concept for showcasing threat monitoring and incident response workflows. Built with plain HTML, CSS, and JavaScript; no build step or package installation is required.

## Run locally

Open `index.html` in a browser, or serve this directory with any static file server, for example:

```sh
python3 -m http.server 8000
```

Then visit `http://localhost:8000`.

## Included interactions

- Search and filter sample incidents by severity or open status.
- Navigate between the overview, incidents, detections, assets, activity log, integrations, and settings views.
- Run the safe Simulation Lab exercise to watch synthetic endpoint and DNS events correlate into an incident.
- Open an incident to review its summary, affected asset, MITRE ATT&CK mapping, and response timeline.
- Simulate investigation, containment, and resolution actions; incident counts update with each status change.
- Switch the threat-activity chart time range.
- Export the sample incident list as a CSV report.

The dashboard uses illustrative sample data and simulated response actions. It is a front-end portfolio project, not a connected monitoring or incident-response system. Google Fonts are used when a network connection is available, with local sans-serif fallbacks.
