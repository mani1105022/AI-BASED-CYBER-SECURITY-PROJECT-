'use client'

import { useState } from 'react'
import { MessageSquare, X, Send } from 'lucide-react'
import { sendChatMessage } from '@/lib/api'

export default function ChatWidget() {
  const [isOpen, setIsOpen] = useState(false)
  const [messages, setMessages] = useState<Array<{role: string, content: string}>>([
    { role: 'assistant', content: 'Hello! I\'m your AI Security Analyst. How can I help you today?' }
  ])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSend = async () => {
    if (!input.trim()) return

    const userMessage = input
    setInput('')
    setMessages(prev => [...prev, { role: 'user', content: userMessage }])
    setLoading(true)

    try {
      const response = await sendChatMessage(userMessage)
      setMessages(prev => [...prev, { role: 'assistant', content: response.data.message }])
    } catch (error) {
      setMessages(prev => [...prev, { 
        role: 'assistant', 
        content: 'Sorry, I encountered an error. Please try again.' 
      }])
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      {/* Chat Button */}
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="fixed bottom-6 right-6 w-14 h-14 bg-cyber-blue hover:bg-cyber-blue/80 
                   rounded-full shadow-cyber flex items-center justify-center 
                   transition-all z-50"
      >
        {isOpen ? <X className="w-6 h-6" /> : <MessageSquare className="w-6 h-6" />}
      </button>

      {/* Chat Window */}
      {isOpen && (
        <div className="fixed bottom-24 right-6 w-96 h-[500px] cyber-card flex flex-col z-50">
          {/* Header */}
          <div className="border-b border-cyber-blue/20 p-4">
            <h3 className="font-bold">AI Security Analyst</h3>
            <p className="text-sm text-gray-400">Ask me anything about threats</p>
          </div>

          {/* Messages */}
          <div className="flex-1 overflow-y-auto scrollbar-thin p-4 space-y-4">
            {messages.map((msg, idx) => (
              <div key={idx} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                <div className={`max-w-[80%] p-3 rounded-lg ${
                  msg.role === 'user' 
                    ? 'bg-cyber-blue/20 border border-cyber-blue' 
                    : 'bg-cyber-darker/50 border border-cyber-blue/10'
                }`}>
                  <p className="text-sm">{msg.content}</p>
                </div>
              </div>
            ))}
            {loading && (
              <div className="flex justify-start">
                <div className="bg-cyber-darker/50 border border-cyber-blue/10 p-3 rounded-lg">
                  <div className="flex gap-1">
                    <div className="w-2 h-2 bg-cyber-blue rounded-full animate-pulse" />
                    <div className="w-2 h-2 bg-cyber-blue rounded-full animate-pulse delay-75" />
                    <div className="w-2 h-2 bg-cyber-blue rounded-full animate-pulse delay-150" />
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Input */}
          <div className="border-t border-cyber-blue/20 p-4">
            <div className="flex gap-2">
              <input
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && handleSend()}
                placeholder="Ask about threats..."
                className="cyber-input flex-1"
                disabled={loading}
              />
              <button
                onClick={handleSend}
                disabled={loading || !input.trim()}
                className="cyber-button p-2 disabled:opacity-50"
              >
                <Send className="w-5 h-5" />
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

