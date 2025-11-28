'use client'

import { useEffect, useState } from 'react'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend } from 'recharts'
import { getThreatDistribution } from '@/lib/api'

const COLORS = ['#ff006e', '#ff8800', '#ffbe0b', '#00d9ff', '#b744ff', '#00ff41']

export default function ThreatDistribution() {
  const [data, setData] = useState([])

  useEffect(() => {
    getThreatDistribution()
      .then((res) => {
        const formatted = Object.entries(res.data)
          .filter(([name]) => name !== 'Benign')
          .map(([name, value]) => ({ name, value }))
        setData(formatted)
      })
      .catch((err) => console.error('Error fetching distribution:', err))
  }, [])

  return (
    <div className="h-80">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            labelLine={false}
            label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
            outerRadius={80}
            fill="#8884d8"
            dataKey="value"
          >
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
            ))}
          </Pie>
          <Tooltip 
            contentStyle={{ 
              backgroundColor: '#0a0e27', 
              border: '1px solid #00d9ff',
              borderRadius: '8px'
            }}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}

