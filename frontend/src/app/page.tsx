"use client";

import { useState, useEffect } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

// Change back to localhost if API calls fail, but WSL IP works too!
const API_BASE = "http://172.20.21.39:8000";

export default function Dashboard() {
  const [scanResult, setScanResult] = useState<string>("No scan run yet.");
  const [isScanning, setIsScanning] = useState(false);
  const [attackStatus, setAttackStatus] = useState("Network is Secure.");
  const [logs, setLogs] = useState<string[]>(["Waiting for Snort..."]);
  
  const [attackType, setAttackType] = useState<string>("tcp");
  const [droppedPackets, setDroppedPackets] = useState<number>(0);
  const [isDefenseActive, setIsDefenseActive] = useState(false);
  
  const [aiAnalysis, setAiAnalysis] = useState<string>("");
  const [aiRule, setAiRule] = useState<string>("");
  const [isAnalyzing, setIsAnalyzing] = useState(false);

  // --- NEW: Recon AI State ---
  const [vulnReport, setVulnReport] = useState<string>("");
  const [isAnalyzingVuln, setIsAnalyzingVuln] = useState(false);

  const runRecon = async () => {
    setIsScanning(true);
    setScanResult("Scanning scanme.nmap.org... This takes a few seconds...");
    setVulnReport(""); // Clear previous report
    try {
      const res = await fetch(`${API_BASE}/api/scan`);
      const data = await res.json();
      setScanResult(data.output || data.error);
    } catch (error) {
      setScanResult("Failed to reach the Python backend.");
    }
    setIsScanning(false);
  };

  // --- NEW: Recon AI Function ---
  const generateVulnReport = async () => {
    setIsAnalyzingVuln(true);
    setVulnReport("🧠 Gemini is analyzing open ports and services...");
    try {
      const res = await fetch(`${API_BASE}/api/ai/nmap-analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_text: scanResult })
      });
      const data = await res.json();
      setVulnReport(data.report || data.error);
    } catch (error) {
      setVulnReport("Failed to generate report.");
    }
    setIsAnalyzingVuln(false);
  };

  const startAttack = async () => {
    setAttackStatus(`Initiating ${attackType.toUpperCase()} Flood...`);
    try {
      await fetch(`${API_BASE}/api/attack/start?type=${attackType}`);
      setAttackStatus(`⚠️ UNDER ATTACK: ${attackType.toUpperCase()} Flood Active`);
    } catch (error) {
      setAttackStatus("Failed to launch attack.");
    }
  };

  const stopAttack = async () => {
    try {
      await fetch(`${API_BASE}/api/attack/stop`);
      setAttackStatus("Attack stopped by user.");
    } catch (error) {}
  };

  const deployDefense = async () => {
    try {
      await fetch(`${API_BASE}/api/defend`);
      setAttackStatus("🛡️ DEFENSE ACTIVE: Attack traffic dropped.");
      setIsDefenseActive(true);
    } catch (error) {}
  };

  const clearDefense = async () => {
    try {
      await fetch(`${API_BASE}/api/defend/clear`);
      setAttackStatus("Firewall rules cleared.");
      setAiAnalysis(""); 
      setAiRule("");
      setIsDefenseActive(false);
      setDroppedPackets(0);
    } catch (error) {}
  };

  const clearLogs = async () => {
    try {
      await fetch(`${API_BASE}/api/logs/clear`);
      setLogs(["Waiting for Snort..."]);
    } catch (error) {
      console.error("Failed to clear logs");
    }
  };

  const analyzeWithAI = async () => {
    setIsAnalyzing(true);
    setAiAnalysis("🧠 Gemini is analyzing the latest network packets...");
    setAiRule("");
    try {
      const res = await fetch(`${API_BASE}/api/ai/analyze`);
      const data = await res.json();
      if (data.error) {
        setAiAnalysis(data.error);
      } else {
        setAiAnalysis(data.analysis);
        setAiRule(data.rule);
      }
    } catch (error) {
      setAiAnalysis("Failed to connect to AI Engine.");
    }
    setIsAnalyzing(false);
  };

  const deployAIDefense = async () => {
    if (!aiRule) return;
    try {
      await fetch(`${API_BASE}/api/ai/defend`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule: aiRule })
      });
      setAttackStatus(`🤖 AI DEFENSE ACTIVE: Rule Deployed`);
      setIsDefenseActive(true);
    } catch (error) {
      setAttackStatus("Failed to deploy AI defense.");
    }
  };

  useEffect(() => {
    const fetchData = async () => {
      try {
        const logRes = await fetch(`${API_BASE}/api/logs`);
        const logData = await logRes.json();
        if (logData.logs) setLogs(logData.logs);
      } catch (error) {
        console.error("Log fetch failed");
      }

      if (isDefenseActive) {
        try {
          const statsRes = await fetch(`${API_BASE}/api/defend/stats`);
          const statsData = await statsRes.json();
          if (statsData.dropped_packets !== undefined) {
            setDroppedPackets(statsData.dropped_packets);
          }
        } catch (error) {
          console.error("Stats fetch failed");
        }
      }
    };
    
    const interval = setInterval(fetchData, 2000);
    return () => clearInterval(interval);
  }, [isDefenseActive]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-50 p-8 font-sans">
      <div className="max-w-7xl mx-auto">
        <h1 className="text-4xl font-bold mb-2 tracking-tight text-emerald-400">Aegis Command Center</h1>
        <p className="text-slate-400 mb-8">Automated Network Reconnaissance, Emulation, and Defense Pipeline.</p>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          
          {/* Panel 1: Reconnaissance */}
          <Card className="bg-slate-900 border-slate-800 flex flex-col h-[600px]">
            <CardHeader>
              <CardTitle className="text-blue-400">Reconnaissance</CardTitle>
            </CardHeader>
            <CardContent className="flex-1 flex flex-col gap-4 overflow-hidden">
              <Button onClick={runRecon} disabled={isScanning} className="w-full bg-blue-600 hover:bg-blue-700 text-white">
                {isScanning ? "Scanning..." : "Run Nmap Scan"}
              </Button>
              
              <div className="flex-1 bg-black p-4 rounded-md overflow-y-auto font-mono text-xs text-green-400 whitespace-pre-wrap border border-slate-800">
                {scanResult}
              </div>

              {/* ONLY SHOW IF A SCAN HAS FINISHED */}
              {scanResult !== "No scan run yet." && !scanResult.includes("Scanning") && (
                <div className="space-y-2">
                  <Button onClick={generateVulnReport} disabled={isAnalyzingVuln} className="w-full bg-purple-600 hover:bg-purple-700 text-white text-xs">
                    {isAnalyzingVuln ? "Analyzing Vulnerabilities..." : "Generate AI Vulnerability Report"}
                  </Button>
                  
                  {vulnReport && (
                    <div className="p-3 bg-black rounded-md border border-purple-900/50 text-xs text-slate-300 whitespace-pre-wrap overflow-y-auto max-h-[120px]">
                      <span className="font-bold text-purple-400 flex items-center gap-2 mb-1">
                        <span>🧠</span> AI Assessment:
                      </span>
                      {vulnReport}
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Panel 2: Threat Emulation & Defense */}
          <Card className="bg-slate-900 border-slate-800 flex flex-col h-[600px]">
            <CardHeader>
              <CardTitle className="text-red-400">Emulation & Defense</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-4 overflow-y-auto">
              
              {/* UPGRADED TEXT COLOR HERE */}
              <div className="p-3 bg-slate-950 border border-slate-800 rounded-md text-center font-semibold text-sm flex flex-col items-center justify-center gap-1">
                <span className="text-slate-100">Status: {attackStatus}</span>
                {isDefenseActive && (
                  <span className="text-emerald-400 text-xs animate-pulse">
                    🛡️ Packets Destroyed: {droppedPackets}
                  </span>
                )}
              </div>
              
              <div className="space-y-2">
                <p className="text-sm text-slate-400 font-medium">Red Team Controls</p>
                <select 
                  value={attackType} 
                  onChange={(e) => setAttackType(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 text-slate-300 text-sm rounded-md p-2 outline-none focus:border-red-500"
                >
                  <option value="tcp">TCP SYN Flood</option>
                  <option value="icmp">ICMP Ping Flood</option>
                  <option value="udp">UDP Flood</option>
                  <option value="xmas">TCP XMAS Flood</option>
                </select>
                <div className="grid grid-cols-2 gap-2">
                  <Button onClick={startAttack} variant="destructive" className="w-full text-xs">Launch Attack</Button>
                  <Button onClick={stopAttack} variant="outline" className="w-full text-slate-900 text-xs">Halt Attack</Button>
                </div>
              </div>

              <div className="space-y-2">
                <p className="text-sm text-slate-400 font-medium">Blue Team (Manual)</p>
                <div className="grid grid-cols-2 gap-2">
                  <Button onClick={deployDefense} className="w-full bg-emerald-600 hover:bg-emerald-700 text-white text-xs">Deploy Firewall</Button>
                  <Button onClick={clearDefense} variant="outline" className="w-full text-slate-900 text-xs">Clear Rules</Button>
                </div>
              </div>

              <div className="space-y-2 pt-4 border-t border-slate-800">
                <p className="text-sm text-purple-400 font-medium flex items-center gap-2">
                  <span>🧠</span> Gemini AI Copilot
                </p>
                <Button onClick={analyzeWithAI} disabled={isAnalyzing} className="w-full bg-purple-600 hover:bg-purple-700 text-white text-xs">
                  {isAnalyzing ? "Analyzing Logs..." : "Analyze Threat & Generate Defense"}
                </Button>

                {aiAnalysis && (
                  <div className="mt-2 p-3 bg-black rounded-md border border-purple-900/50 flex flex-col gap-2">
                    <p className="text-xs text-slate-300 leading-relaxed"><span className="font-bold text-purple-400">Analysis:</span> {aiAnalysis}</p>
                    {aiRule && (
                      <>
                        <code className="block text-[10px] text-emerald-400 bg-slate-900 p-2 rounded font-mono break-all">
                          {aiRule}
                        </code>
                        <Button onClick={deployAIDefense} size="sm" className="w-full bg-emerald-600 hover:bg-emerald-700 text-white text-xs mt-1">
                          Execute AI Rule
                        </Button>
                      </>
                    )}
                  </div>
                )}
              </div>
            </CardContent>
          </Card>

          {/* Panel 3: Intrusion Detection Logs */}
          <Card className="bg-slate-900 border-slate-800 flex flex-col h-[600px]">
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-amber-400">Intrusion Detection</CardTitle>
              <Button onClick={clearLogs} variant="outline" size="sm" className="h-7 text-xs text-slate-800">Clear Logs</Button>
            </CardHeader>
            <CardContent className="flex-1 flex flex-col overflow-hidden">
              <div className="flex-1 bg-black p-4 rounded-md overflow-y-auto font-mono text-[10px] leading-tight text-red-500 whitespace-pre-wrap flex flex-col gap-2">
                {logs.map((log, index) => (
                  <div key={index}>{log}</div>
                ))}
              </div>
            </CardContent>
          </Card>

        </div>
      </div>
    </div>
  );
}