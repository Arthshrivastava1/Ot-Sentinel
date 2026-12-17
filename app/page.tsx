"use client";

import { useEffect, useState } from "react";

type Sensor = {
  Timestamp: string;
  Temperature: number;
  Pressure: number;
  Motor_Status: string;
  Alert: string;
};

type Overview = {
  demo: boolean;
  persistent: boolean;
  latest: Sensor | null;
  sensor_count: number;
  health: { score: number; status: string; communication: string };
  anomalies: Array<{ id: string; timestamp: string; severity: string; type: string; evidence: string }>;
  events: Array<{ Event_ID: string; Timestamp: string; Event_Type: string; Severity: string; Source: string }>;
  incidents: Array<{ Incident_ID: string; Start_Time: string; Severity: string; Correlated_Events: string }>;
};

const emptyOverview: Overview = {
  demo: true,
  persistent: false,
  latest: null,
  sensor_count: 0,
  health: { score: 0, status: "Loading", communication: "Unknown" },
  anomalies: [],
  events: [],
  incidents: [],
};

export default function Dashboard() {
  const [data, setData] = useState<Overview>(emptyOverview);
  const [error, setError] = useState("");

  async function refresh() {
    try {
      const response = await fetch("/api/v1/overview", { cache: "no-store" });
      if (!response.ok) throw new Error(`API returned ${response.status}`);
      setData(await response.json());
      setError("");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to load demo data");
    }
  }

  useEffect(() => {
    refresh();
  }, []);

  const latest = data.latest;

  return (
    <main>
      <header className="topbar">
        <div>
          <div className="eyebrow">OT SENTINEL / DEMONSTRATION</div>
          <h1>Industrial Security Operations</h1>
        </div>
        <div className="status"><span /> Simulation online</div>
      </header>

      <section className="banner">
        <strong>Educational demo mode.</strong> Data is simulated and ephemeral. It is not persistent SIEM storage and must not be used to monitor real industrial systems.
      </section>

      {error && <section className="error">Unable to load backend: {error}</section>}

      <section className="metrics">
        <Metric label="Health" value={`${data.health.score}/100`} detail={data.health.status} />
        <Metric label="Temperature" value={latest ? `${latest.Temperature.toFixed(2)} °C` : "--"} detail="Latest simulated reading" />
        <Metric label="Pressure" value={latest ? `${latest.Pressure.toFixed(2)} Bar` : "--"} detail="Latest simulated reading" />
        <Metric label="Motor" value={latest?.Motor_Status ?? "--"} detail="PLC-01 demonstration" />
      </section>

      <section className="grid">
        <article className="panel wide">
          <PanelHeader title="Security events" action={<button onClick={refresh}>Refresh</button>} />
          <div className="tableWrap">
            <table>
              <thead><tr><th>Time</th><th>Event</th><th>Severity</th><th>Source</th></tr></thead>
              <tbody>
                {data.events.slice(0, 12).map((event) => (
                  <tr key={event.Event_ID}>
                    <td>{event.Timestamp}</td>
                    <td>{event.Event_Type}</td>
                    <td><Severity value={event.Severity} /></td>
                    <td>{event.Source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>

        <article className="panel">
          <PanelHeader title="Engine anomalies" />
          <div className="list">
            {data.anomalies.slice(0, 8).map((item) => (
              <div className="listItem" key={item.id}>
                <div><Severity value={item.severity} /><b>{item.type}</b></div>
                <small>{item.evidence}</small>
              </div>
            ))}
            {data.anomalies.length === 0 && <p className="muted">No anomalies in the demo dataset.</p>}
          </div>
        </article>

        <article className="panel">
          <PanelHeader title="Correlated incidents" />
          <div className="list">
            {data.incidents.slice(0, 8).map((incident) => (
              <div className="listItem" key={incident.Incident_ID}>
                <div><Severity value={incident.Severity} /><b>{incident.Incident_ID}</b></div>
                <small>{incident.Correlated_Events}</small>
              </div>
            ))}
            {data.incidents.length === 0 && <p className="muted">No correlated incidents in the demo dataset.</p>}
          </div>
        </article>
      </section>
    </main>
  );
}

function Metric({ label, value, detail }: { label: string; value: string; detail: string }) {
  return <article className="metric"><small>{label}</small><strong>{value}</strong><span>{detail}</span></article>;
}

function PanelHeader({ title, action }: { title: string; action?: React.ReactNode }) {
  return <div className="panelHeader"><h2>{title}</h2>{action}</div>;
}

function Severity({ value }: { value: string }) {
  return <span className={`severity ${value.toLowerCase()}`}>{value}</span>;
}
