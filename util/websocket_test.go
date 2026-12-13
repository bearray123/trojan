package util

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWebsocketConcurrentWritesAreSerializedBeforeClose(t *testing.T) {
	failure := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := InitWebsocket(w, r)
		if err != nil {
			failure <- err
			return
		}
		defer connection.WsClose()
		var wg sync.WaitGroup
		var lock sync.Mutex
		var first error
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if err := connection.WsWrite(websocket.TextMessage, []byte(fmt.Sprint(i))); err != nil {
					lock.Lock()
					if first == nil {
						first = err
					}
					lock.Unlock()
				}
			}(i)
		}
		wg.Wait()
		failure <- first
	}))
	defer server.Close()
	connection, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	messages := map[string]bool{}
	for i := 0; i < 50; i++ {
		_, body, err := connection.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		messages[string(body)] = true
	}
	if len(messages) != 50 {
		t.Fatal("queued frame was lost on close")
	}
	if err := <-failure; err != nil {
		t.Fatal(err)
	}
}
