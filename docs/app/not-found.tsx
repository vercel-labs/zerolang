import Link from "next/link";

export default function NotFound() {
  return (
    <div className="page">
      <h1>Page not found</h1>
      <p>The page you asked for does not exist on this site.</p>
      <p>
        Start from <Link href="/">the overview</Link>, or read the{" "}
        <Link href="/program-format">program format</Link>.
      </p>
    </div>
  );
}
