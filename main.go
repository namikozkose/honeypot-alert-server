package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
)

type ThreatAlert struct {
	AgentID    string `json:"agent_id"`
	AttackerIP string `json:"attacker_ip"`
	AttackType string `json:"attack_type"`
	RawHex     string `json:"raw_hex"`
	Timestamp  string `json:"timestamp"`
}

var (
	mutex   sync.Mutex
	history []ThreatAlert
	logPath string
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP dinleme adresi")
	flag.StringVar(&logPath, "log", "events.jsonl", "Olay kayıt dosyası")
	flag.Parse()

	http.HandleFunc("/api/alert", handlePostAlert)
	http.HandleFunc("/api/alerts", handleListAlerts)

	fmt.Printf("[+] Alarm Sunucusu başlatıldı: http://%s\n", *addr)
	fmt.Println("[+] POST /api/alert  -> yeni alarm kaydı")
	fmt.Println("[+] GET  /api/alerts -> son alarmları listele")
	fmt.Println("------------------------------------------------------------------------")

	log.Fatal(http.ListenAndServe(*addr, nil))
}

func handlePostAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Sadece POST kabul edilir", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()

	var alert ThreatAlert
	if err := json.NewDecoder(r.Body).Decode(&alert); err != nil {
		http.Error(w, "Geçersiz JSON verisi", http.StatusBadRequest)
		return
	}

	if alert.AgentID == "" || alert.AttackerIP == "" {
		http.Error(w, "agent_id ve attacker_ip zorunlu", http.StatusBadRequest)
		return
	}

	if alert.Timestamp == "" {
		alert.Timestamp = time.Now().Format(time.RFC3339)
	}

	lineBytes, marshalErr := json.Marshal(alert)

	mutex.Lock()
	history = append(history, alert)
	if len(history) > 200 {
		history = history[len(history)-200:]
	}
	if marshalErr == nil && logPath != "" {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err == nil {
			f.Write(append(lineBytes, '\n'))
			f.Close()
		}
	}
	fmt.Printf("[ALARM] Ajan: %s | IP: %s | Tip: %s | Zaman: %s\n",
		alert.AgentID, alert.AttackerIP, alert.AttackType, alert.Timestamp)
	mutex.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"ok"}`))
}

func handleListAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Sadece GET kabul edilir", http.StatusMethodNotAllowed)
		return
	}

	mutex.Lock()
	snapshot := make([]ThreatAlert, len(history))
	copy(snapshot, history)
	mutex.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(snapshot)
}
