import type { Metadata } from 'next'
import { Inter } from 'next/font/google'
import './globals.css'

const inter = Inter({ subsets: ['latin'] })

export const metadata: Metadata = {
  title: 'Cybersecurity Threat Prediction Agent',
  description: 'AI-powered real-time network threat detection and response',
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html lang="en" className="dark">
      <body className={`${inter.className} bg-cyber-darker text-white antialiased`}>
        {children}
      </body>
    </html>
  )
}

