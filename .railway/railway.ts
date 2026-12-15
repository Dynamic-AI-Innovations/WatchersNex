import { defineRailway, github, postgres, project, service, volume } from "railway/iac";

export default defineRailway(() => {
  const WatchersNex = github("Dynamic-AI-Innovations/WatchersNex", { branch: "main", checkSuites: true });

  const Postgres = postgres("Postgres", { region: "europe-west4-drams3a" });
  Postgres.networking = { privateNetworkEndpoint: "postgres" };
  const postgresVolume = volume("postgres-volume", { alerts: { usage: { "100": {}, "80": {}, "95": {} } }, allowOnlineResize: true, region: "europe-west4-drams3a", sizeMB: 5000 });
  const worker = service("worker", {
    source: WatchersNex,
    build: { buildEnvironment: "V3", builder: "DOCKERFILE", dockerfilePath: "apps/api/Dockerfile" },
    start: "node dist/worker.js",
    replicas: { "europe-west4-drams3a": 1 },
  });
  const api = service("api", {
    source: WatchersNex,
    build: { buildEnvironment: "V3", builder: "DOCKERFILE", dockerfilePath: "apps/api/Dockerfile" },
    healthcheck: "/readyz",
    healthcheckTimeout: 120,
    preDeploy: "node dist/db/predeploy.js",
    replicas: { "europe-west4-drams3a": 1 },
    deploy: { preDeployTimeoutSeconds: 300, restartPolicyMaxRetries: 5 },
  });

  return project("watchersnex", {
    variables: { managed: false },
    resources: [worker, api, Postgres, postgresVolume],
  });
});
