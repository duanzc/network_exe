package fingerprint

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func startTCP(t *testing.T, handler func(c net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				handler(c)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func dialProbe(t *testing.T, ip string, port int, fn func(c net.Conn) *probeInfo) *probeInfo {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	return fn(conn)
}

func TestProbeHTTPAndONVIF(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/onvif/device_service" && r.Method == "POST" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`<s:Envelope><s:Body><GetSystemDateAndTimeResponse/></s:Body></s:Envelope>`))
			return
		}
		w.Header().Set("Server", "App-webs/1.0 Hikvision")
		_, _ = w.Write([]byte(`<html><head><title>Hikvision IPC Login</title></head></html>`))
	}))
	defer ts.Close()
	addr := ts.Listener.Addr().(*net.TCPAddr)
	conn, err := net.DialTimeout("tcp", addr.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	info := probeHTTPPlain(conn, "127.0.0.1", addr.Port, false, 2*time.Second)
	if info == nil || !strings.Contains(info.Protocol, "HTTP") {
		t.Fatalf("unexpected info: %+v", info)
	}
	if !strings.Contains(info.Device, "摄像机") || !strings.Contains(info.Device, "ONVIF") {
		t.Errorf("want camera+ONVIF device, got %q", info.Device)
	}
	if !strings.Contains(info.Title, "Hikvision") {
		t.Errorf("want title with Hikvision, got %q", info.Title)
	}
	t.Logf("http info: %s | %s | %v", info.Protocol, info.Device, info.Detail)
}

func TestProbeBannersAndProtocols(t *testing.T) {
	// SSH banner
	ip, port := startTCP(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
		time.Sleep(200 * time.Millisecond)
	})
	if info := dialProbe(t, ip, port, func(c net.Conn) *probeInfo { return probeBanner(c, 22, time.Second) }); info == nil || info.Protocol != "SSH" {
		t.Errorf("SSH banner: %+v", info)
	}

	// RTSP camera
	ip, port = startTCP(t, func(c net.Conn) {
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision-Webs\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n"))
	})
	if info := dialProbe(t, ip, port, func(c net.Conn) *probeInfo { return probeRTSP(c, "127.0.0.1", 554, time.Second) }); info == nil || info.Protocol != "RTSP" || !strings.Contains(info.Device, "海康") {
		t.Errorf("RTSP: %+v", info)
	}

	// Redis
	ip, port = startTCP(t, func(c net.Conn) {
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("+PONG\r\n"))
	})
	if info := dialProbe(t, ip, port, func(c net.Conn) *probeInfo { return probeRedis(c, time.Second) }); info == nil || !strings.Contains(info.Protocol, "Redis") {
		t.Errorf("Redis: %+v", info)
	}

	// Modbus device identification
	ip, port = startTCP(t, func(c net.Conn) {
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
		// MBAP(7) + 2B 0E 01 + conformity 01 + more 00 + next 00 + numObj 02 + obj 0x00 "ACME" + obj 0x04 "M100"
		resp := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x01, 0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x02, 0x00, 0x04, 'A', 'C', 'M', 'E', 0x04, 0x04, 'M', '1', '0', '0'}
		_, _ = c.Write(resp)
	})
	if info := dialProbe(t, ip, port, func(c net.Conn) *probeInfo { return probeModbus(c, time.Second) }); info == nil || !strings.Contains(info.Title, "ACME") || !strings.Contains(info.Title, "M100") {
		t.Errorf("Modbus: %+v", info)
	}

	// MQTT CONNACK
	ip, port = startTCP(t, func(c net.Conn) {
		buf := make([]byte, 128)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte{0x20, 0x02, 0x00, 0x00})
	})
	if info := dialProbe(t, ip, port, func(c net.Conn) *probeInfo { return probeMQTT(c, time.Second) }); info == nil || !strings.Contains(info.Protocol, "MQTT") {
		t.Errorf("MQTT: %+v", info)
	}

	// generic probe on a non-standard HTTP port
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		_, _ = w.Write([]byte(`<title>Router Admin</title>`))
	}))
	defer ts.Close()
	addr := ts.Listener.Addr().(*net.TCPAddr)
	if info := genericProbe("127.0.0.1", "127.0.0.1", addr.Port, 1500*time.Millisecond); info == nil || !strings.Contains(info.Protocol, "HTTP") {
		t.Errorf("generic HTTP: %+v", info)
	}
}

func TestRunAgainstLocalHTTP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/onvif/device_service" {
			_, _ = w.Write([]byte(`<s:Envelope><s:Body><GetSystemDateAndTimeResponse/></s:Body></s:Envelope>`))
			return
		}
		w.Header().Set("Server", "nginx")
		_, _ = w.Write([]byte(`<title>Hello</title>`))
	}))
	defer ts.Close()
	addr := ts.Listener.Addr().(*net.TCPAddr)
	var events []string
	done := make(chan Summary, 1)
	Run(t.Context(), Request{TaskID: "t1", Hosts: []string{"127.0.0.1"}, Ports: []int{addr.Port}, TimeoutMs: 1500, Concurrency: 4}, func(ev string, data any) {
		events = append(events, ev)
		if ev == "fp:done" {
			done <- data.(Summary)
		}
	})
	sum := <-done
	if sum.Open != 1 || len(sum.Results) != 1 || !sum.Results[0].Open {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if !strings.Contains(sum.Results[0].Protocol, "HTTP") {
		t.Errorf("port %d should be identified as HTTP, got %+v", addr.Port, sum.Results[0])
	}
	t.Logf("events=%v result=%+v", events, sum.Results[0])
}
