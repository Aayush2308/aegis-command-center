from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import subprocess
import os 
import signal 
from pydantic import BaseModel
from dotenv import load_dotenv

from langchain_community.document_loaders import TextLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_google_genai import GoogleGenerativeAIEmbeddings, ChatGoogleGenerativeAI
from langchain_community.vectorstores import FAISS
from langchain_classic.chains import RetrievalQA

load_dotenv()
app  = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

print("🧠 Booting up Gemini AI and building Vector Database...")
try:
    loader = TextLoader("knowledge_base.md")
    docs = loader.load()
    splitter = RecursiveCharacterTextSplitter(chunk_size=500, chunk_overlap=50)
    chunks = splitter.split_documents(docs)
    embeddings = GoogleGenerativeAIEmbeddings(model="models/gemini-embedding-001")
    vector_db = FAISS.from_documents(chunks, embeddings)
    llm = ChatGoogleGenerativeAI(model="gemini-2.5-flash", temperature=0)
    qa_chain = RetrievalQA.from_chain_type(
        llm=llm,
        chain_type="stuff",
        retriever=vector_db.as_retriever()
    )
    print("✅ AI Engine Ready! Shield is online.")
except Exception as e:
    print(f"⚠️ AI Setup Failed: {e}")
    qa_chain = None

@app.get("/")
def read_root():
    return {"status": "Aegis Backend is running"}

@app.get("/api/scan")
def run_nmap():
    try: 
        result = subprocess.run(["nmap", "-sV", "scanme.nmap.org"], capture_output=True, text=True)
        return {"output": result.stdout}
    except Exception as e:
        return {"error": str(e)} 

# --- THREAT EMULATION ENDPOINTS ---
active_attack_process = None 

@app.get('/api/attack/start')
def start_attack(type: str = "tcp"): 
    global active_attack_process 
    
    if active_attack_process is not None: 
        return {"status": "Attack is already running"}
    
    try: 
        attack_commands = {
            "tcp": ["hping3", "-S", "-p", "80", "-i", "u100000", "127.0.0.1"],
            "icmp": ["hping3", "-1", "-i", "u100000", "127.0.0.1"],
            "udp": ["hping3", "-2", "-p", "80", "-i", "u100000", "127.0.0.1"], 
            "xmas": ["hping3", "-F", "-P", "-U", "-p", "80", "-i", "u100000", "127.0.0.1"]
        }
        cmd = attack_commands.get(type, attack_commands["tcp"])
        
        active_attack_process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL, 
            stderr=subprocess.DEVNULL
        )
        return {"status": f"Attack ({type.upper()}) started successfully!!", "PID" : active_attack_process.pid}
    except Exception as e: 
        return {"error": str(e)}
    
@app.get("/api/attack/stop")
def stop_attack(): 
    global active_attack_process
    if active_attack_process is None:
        return {"status": "No attack is currently running."}
    try:
        active_attack_process.terminate()
        active_attack_process.wait() 
        active_attack_process = None
        return {"status": "Attack stopped successfully."}
    except Exception as e:
        return {"error": str(e)}

# --- DEFENSE & LOGGING ENDPOINTS ---
@app.get("/api/defend")
def apply_defense():
    try:
        rule = ["iptables", "-A", "INPUT", "-p", "tcp", "--syn", "-s", "127.0.0.1", "-j", "DROP"]
        subprocess.run(rule, check=True)
        return {"status": "Defense applied! Local TCP SYN packets are now being blocked."}
    except subprocess.CalledProcessError as e:
        return {"error": f"Failed to apply defense: {str(e)}"}

@app.get("/api/defend/clear")
def clear_defense():
    try:
        subprocess.run(["iptables", "-F"], check=True)
        return {"status": "Firewall rules cleared. The network is open again."}
    except Exception as e:
        return {"error": str(e)}

@app.get("/api/defend/stats")
def get_defense_stats():
    try:
        result = subprocess.run(["iptables", "-nvx", "-L", "INPUT"], capture_output=True, text=True)
        dropped_packets = 0
        for line in result.stdout.split('\n'):
            if "DROP" in line and "127.0.0.1" in line:
                parts = line.split()
                if len(parts) >= 1:
                    dropped_packets += int(parts[0]) 
        return {"dropped_packets": dropped_packets}
    except Exception as e:
        return {"error": str(e)}

@app.get("/api/logs")
def get_snort_logs():
    log_file = "/var/log/snort/alert"
    try: 
        if not os.path.exists(log_file):
            return {"logs": ["Waiting for Snort to generate alerts..."]}
        with open(log_file, "r") as f: 
            lines = f.readlines()
            last_lines = lines[-10:] if len(lines) > 10 else lines
            clean_lines = [line.strip() for line in last_lines]
            return {"logs": clean_lines}
    except Exception as e: 
        return {"error": f"Could not read logs: {str(e)}"}

# --- NEW: CLEAR LOGS ENDPOINT ---
@app.get("/api/logs/clear")
def clear_snort_logs():
    try:
        # Truncate empties the file safely without disconnecting Snort
        subprocess.run(["truncate", "-s", "0", "/var/log/snort/alert"], check=True)
        return {"status": "Logs cleared successfully."}
    except Exception as e:
        return {"error": str(e)}

# --- AI ENDPOINTS ---

# --- RECONNAISSANCE AI REPORT ---
class NmapData(BaseModel):
    raw_text: str

@app.post("/api/ai/nmap-analyze")
def analyze_nmap(data: NmapData):
    if llm is None:
        return {"error": "AI Engine offline."}
    try:
        # We ask Gemini to analyze the text without using the FAISS database
        prompt = f"""
        You are a Senior Penetration Tester. Analyze this raw Nmap scan result:
        
        {data.raw_text}
        
        Provide a brief, professional vulnerability report. List 2 or 3 potential risks based on the open ports and service versions found, and a 1-sentence recommendation. Keep it concise.
        """
        response = llm.invoke(prompt)
        return {"report": response.content}
    except Exception as e:
        return {"error": str(e)}


@app.get("/api/ai/analyze")
def analyze_threat():
    if qa_chain is None:
        return {"error": "AI Engine is offline."}
        
    log_file = "/var/log/snort/alert"
    if not os.path.exists(log_file):
        return {"error": "No logs found to analyze. Start an attack first!"}
        
    try:
        with open(log_file, "r") as f:
            lines = f.readlines()
            if not lines:
                return {"error": "Log file is empty."}
            
            # UPGRADE: Feed the last 10 logs to Gemini so it sees the whole picture
            last_10_lines = "\n".join([line.strip() for line in lines[-10:]])
            
        prompt = f"""
        You are an elite cybersecurity AI. Analyze this block of recent raw Snort logs:
        
        {last_10_lines}
        
        Identify the primary attack and find the exact mitigation rule from your knowledge base.
        
        CRITICAL INSTRUCTION FOR UDP FLOODS: If you see BOTH {{UDP}} and {{ICMP}} traffic in the same log block, this is definitively a UDP Flood. The ICMP packets are just 'destination unreachable' OS error responses caused by the UDP flood. In this scenario, you MUST classify it as a UDP Flood and return the UDP defense rule.
        
        Reply STRICTLY in this format, with no extra formatting, markdown, or text:
        Analysis: [One short sentence explaining the attack]
        Rule: [The exact iptables command from the knowledge base]
        """
        
        response = qa_chain.invoke(prompt)
        result_text = response['result']
        
        analysis = "Analysis failed."
        rule = ""
        for line in result_text.split('\n'):
            if line.startswith("Analysis:"):
                analysis = line.replace("Analysis:", "").strip()
            elif line.startswith("Rule:"):
                rule = line.replace("Rule:", "").replace("`", "").strip()
                
        return {
            "raw_log": last_10_lines,
            "analysis": analysis,
            "rule": rule
        }
    except Exception as e:
        return {"error": str(e)}

class DefenseRule(BaseModel):
    rule: str

@app.post("/api/ai/defend")
def execute_ai_defense(defense: DefenseRule):
    try:
        rule_list = defense.rule.split(" ")
        subprocess.run(rule_list, check=True)
        return {"status": f"AI Defense Deployed: {defense.rule}"}
    except Exception as e:
        return {"error": f"Failed to apply AI defense: {str(e)}"}
    
    
