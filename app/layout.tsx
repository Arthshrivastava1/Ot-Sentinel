import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "OT SENTINEL | Industrial SOC",
  description: "Educational OT cybersecurity demonstration dashboard",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
