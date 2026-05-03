import Dashboard from "./Dashboard";

const BASE_URL = import.meta.env.VITE_API_URL ?? "http://localhost:9090";
const ADMIN_TOKEN = import.meta.env.VITE_ADMIN_TOKEN ?? "changeme-admin-token";

export default function App() {
  return <Dashboard baseUrl={BASE_URL} adminToken={ADMIN_TOKEN} />;
}
