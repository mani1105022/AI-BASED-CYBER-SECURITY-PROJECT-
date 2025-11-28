'use client'

import { useEffect, useState } from 'react'
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts'
import { getThreatTimeline } from '@/lib/api'

export default function ThreatTimeline() {
  const [data, setData] = useState([])

  useEffect(() => {
    getThreatTimeline(24)
      .then((res) => {
        const formatted = res.data.map((item: any) => ({
          time: new Date(item.timestamp).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
          Critical: item.critical,
          High: item.high,
          Medium: item.medium,
          Low: item.low,
        }))
        setData(formatted)
      })
      .catch((err) => console.error('Error fetching timeline:', err))
  }, [])

  return (
    <div className="h-80">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(0, 217, 255, 0.1)" />
          <XAxis 
            dataKey="time" 
            stroke="rgba(255, 255, 255, 0.5)" 
            tick={{ fill: 'rgba(255, 255, 255, 0.7)' }}
          />
          <YAxis 
            stroke="rgba(255, 255, 255, 0.5)" 
            tick={{ fill: 'rgba(255, 255, 255, 0.7)' }}
          />
          <Tooltip 
            contentStyle={{ 
              backgroundColor: '#0a0e27', 
              border: '1px solid #00d9ff',
              borderRadius: '8px'
            }}
          />
          <Legend />
          <Line type="monotone" dataKey="Critical" stroke="#ff006e" strokeWidth={2} dot={false} />
          <Line type="monotone" dataKey="High" stroke="#ff8800" strokeWidth={2} dot={false} />
          <Line type="monotone" dataKey="Medium" stroke="#ffbe0b" strokeWidth={2} dot={false} />
          <Line type="monotone" dataKey="Low" stroke="#00d9ff" strokeWidth={2} dot={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}

