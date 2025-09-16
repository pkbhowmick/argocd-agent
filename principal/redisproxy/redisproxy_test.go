// Copyright 2025 The argocd-agent Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package redisproxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/argoproj-labs/argocd-agent/internal/event"
)

func Test_extractAgentNameFromRedisCommandKey(t *testing.T) {

	logEntry := log()

	type testEntry struct {
		name          string
		key           string
		value         string
		errorExpected bool
	}

	testEntries := []testEntry{
		{
			name:          "'app|managed-resources' with name/namespace",
			key:           "app|managed-resources|agent-managed_my-app|1.8.3",
			value:         "agent-managed",
			errorExpected: false,
		},
		{
			name:          "'app|resources-tree' with name/namespace",
			key:           "app|resources-tree|agent-managed_my-app|1.8.3.gz",
			value:         "agent-managed",
			errorExpected: false,
		},
		{
			name:          "'app|managed-resources' with only namespace",
			key:           "app|managed-resources|my-app|1.8.3",
			value:         "",
			errorExpected: true,
		},
		{
			name:          "'app|resources-tree' with only namespace",
			key:           "app|resources-tree|my-app|1.8.3.gz",
			value:         "",
			errorExpected: true,
		},
		{
			name:          "'app|resources-tree' with unexpected field format",
			key:           "app|resources-tree|agent-managed_my-app|THIS FIELD IS UNEXPECTED|1.8.3.gz",
			value:         "",
			errorExpected: true,
		},
		{
			name:          "mfst| key",
			key:           "mfst|annotation:app.kubernetes.io/instance|agent-managed_my-app|(revision id)|guestbook|3093507789|1.8.3.gz",
			value:         "",
			errorExpected: false,
		},
		{
			name:          "unexpected key should just return empty value, so it will be forwarded to principal",
			key:           "some other unexpected key",
			value:         "",
			errorExpected: false,
		},
	}

	for _, testEntry := range testEntries {

		t.Run(testEntry.name, func(t *testing.T) {
			res, err := extractAgentNameFromRedisCommandKey(testEntry.key, logEntry)

			require.Equal(t, testEntry.value, res)
			require.Equal(t, testEntry.errorExpected, err != nil, "err: %v", err)

		})

	}
}

// mockArgoCDRedisWriter is a mock implementation of argoCDRedisWriter interface for testing
type mockArgoCDRedisWriter struct {
	writeToArgoCDRedisSocketCalled bool
	writtenBytes                   []byte
	returnError                    error
}

func (m *mockArgoCDRedisWriter) writeToArgoCDRedisSocket(logCtx *logrus.Entry, bytes []byte) error {
	m.writeToArgoCDRedisSocketCalled = true
	m.writtenBytes = bytes
	return m.returnError
}

func Test_handleInternalNotify(t *testing.T) {
	logEntry := log()

	t.Run("successful internal notify with valid command", func(t *testing.T) {
		mockWriter := &mockArgoCDRedisWriter{}
		channelName := "app|managed-resources|agent-managed_my-app|1.8.3"
		vals := []string{constInternalNotify, channelName}

		err := handleInternalNotify(vals, mockWriter, logEntry)

		require.NoError(t, err)
		require.True(t, mockWriter.writeToArgoCDRedisSocketCalled)

		expectedMsg := fmt.Sprintf(">3\r\n$7\r\nmessage\r\n$%d\r\n%s\r\n$0\r\n\r\n", len([]byte(channelName)), channelName)
		require.Equal(t, expectedMsg, string(mockWriter.writtenBytes))
	})

	t.Run("successful internal notify with different channel name", func(t *testing.T) {
		mockWriter := &mockArgoCDRedisWriter{}
		channelName := "app|resources-tree|test-agent_my-app|1.8.4.gz"
		vals := []string{constInternalNotify, channelName}

		err := handleInternalNotify(vals, mockWriter, logEntry)

		require.NoError(t, err)
		require.True(t, mockWriter.writeToArgoCDRedisSocketCalled)

		expectedMsg := fmt.Sprintf(">3\r\n$7\r\nmessage\r\n$%d\r\n%s\r\n$0\r\n\r\n", len([]byte(channelName)), channelName)
		require.Equal(t, expectedMsg, string(mockWriter.writtenBytes))
	})

	t.Run("error when command is not internal-notify", func(t *testing.T) {
		mockWriter := &mockArgoCDRedisWriter{}
		channelName := "app|managed-resources|agent-managed_my-app|1.8.3"
		vals := []string{"invalid-command", channelName}

		err := handleInternalNotify(vals, mockWriter, logEntry)

		require.Error(t, err)
		require.Contains(t, err.Error(), "unexpected internal message command: invalid-command")
		require.False(t, mockWriter.writeToArgoCDRedisSocketCalled)
	})

	t.Run("error when writeToArgoCDRedisSocket fails", func(t *testing.T) {
		mockWriter := &mockArgoCDRedisWriter{
			returnError: fmt.Errorf("write socket error"),
		}
		channelName := "app|managed-resources|agent-managed_my-app|1.8.3"
		vals := []string{constInternalNotify, channelName}

		err := handleInternalNotify(vals, mockWriter, logEntry)

		require.Error(t, err)
		require.Contains(t, err.Error(), "unable to write response")
		require.True(t, mockWriter.writeToArgoCDRedisSocketCalled)
	})

}

// mockSendSynchronousMessageToAgentFunc is a mock implementation of sendSynchronousMessageToAgentFuncType
type mockSendSynchronousMessageToAgentFunc struct {
	callCount        int
	lastAgentName    string
	lastConnUUID     string
	lastBody         event.RedisCommandBody
	responseToReturn *event.RedisResponseBody
}

func (m *mockSendSynchronousMessageToAgentFunc) call(agentName string, connectionUUID string, body event.RedisCommandBody) *event.RedisResponseBody {
	m.callCount++
	m.lastAgentName = agentName
	m.lastConnUUID = connectionUUID
	m.lastBody = body
	return m.responseToReturn
}

func Test_handleAgentGet(t *testing.T) {
	logEntry := log()

	t.Run("successful get with cache hit", func(t *testing.T) {
		// Setup mocks
		mockWriter := &mockArgoCDRedisWriter{}
		mockSendFunc := &mockSendSynchronousMessageToAgentFunc{
			responseToReturn: &event.RedisResponseBody{
				Get: &event.RedisResponseBodyGet{
					Bytes:    []byte("test-data"),
					CacheHit: true,
					Error:    "",
				},
			},
		}

		// Create RedisProxy instance
		rp := &RedisProxy{
			sendSynchronousMessageToAgentFn: mockSendFunc.call,
		}

		// Setup connection state
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		connState := &connectionState{
			connectionCtx:      ctx,
			connectionCancelFn: cancel,
			connUUID:           "test-connection-uuid",
			pingRoutineStarted: make(map[string]bool),
		}

		// Test data
		key := "app|managed-resources|test-agent_my-app|1.8.3"
		agentName := "test-agent"

		// Call the function
		err := rp.handleAgentGet(connState, key, mockWriter, agentName, logEntry)

		// Assertions
		require.NoError(t, err)
		require.Equal(t, 1, mockSendFunc.callCount)
		require.Equal(t, agentName, mockSendFunc.lastAgentName)
		require.Equal(t, "test-connection-uuid", mockSendFunc.lastConnUUID)
		require.NotNil(t, mockSendFunc.lastBody.Get)
		require.Equal(t, key, mockSendFunc.lastBody.Get.Key)

		// Check that the correct response was written
		require.True(t, mockWriter.writeToArgoCDRedisSocketCalled)
		expectedResponse := fmt.Sprintf("$%d\r\n%s\r\n", len([]byte("test-data")), "test-data")
		require.Equal(t, expectedResponse, string(mockWriter.writtenBytes))
	})

	t.Run("successful get with empty cache hit", func(t *testing.T) {
		// Setup mocks
		mockWriter := &mockArgoCDRedisWriter{}
		mockSendFunc := &mockSendSynchronousMessageToAgentFunc{
			responseToReturn: &event.RedisResponseBody{
				Get: &event.RedisResponseBodyGet{
					Bytes:    []byte{},
					CacheHit: true,
					Error:    "",
				},
			},
		}

		// Create RedisProxy instance
		rp := &RedisProxy{
			sendSynchronousMessageToAgentFn: mockSendFunc.call,
		}

		// Setup connection state
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		connState := &connectionState{
			connectionCtx:      ctx,
			connectionCancelFn: cancel,
			connUUID:           uuid.New().String(),
			pingRoutineStarted: make(map[string]bool),
		}

		// Test data
		key := "app|resources-tree|agent-managed_test-app|1.8.4.gz"
		agentName := "agent-managed"

		// Call the function
		err := rp.handleAgentGet(connState, key, mockWriter, agentName, logEntry)

		// Assertions
		require.NoError(t, err)
		require.Equal(t, 1, mockSendFunc.callCount)
		require.True(t, mockWriter.writeToArgoCDRedisSocketCalled)
		expectedResponse := "$0\r\n\r\n"
		require.Equal(t, expectedResponse, string(mockWriter.writtenBytes))
	})

	t.Run("cache miss returns 'CacheHit: false', with empty error string", func(t *testing.T) {
		// Setup mocks
		mockWriter := &mockArgoCDRedisWriter{}
		mockSendFunc := &mockSendSynchronousMessageToAgentFunc{
			responseToReturn: &event.RedisResponseBody{
				Get: &event.RedisResponseBodyGet{
					Bytes:    nil,
					CacheHit: false,
					Error:    "",
				},
			},
		}

		// Create RedisProxy instance
		rp := &RedisProxy{
			sendSynchronousMessageToAgentFn: mockSendFunc.call,
		}

		// Setup connection state
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		connState := &connectionState{
			connectionCtx:      ctx,
			connectionCancelFn: cancel,
			connUUID:           uuid.New().String(),
			pingRoutineStarted: make(map[string]bool),
		}

		// Test data
		key := "app|managed-resources|test-agent_my-app|1.8.3"
		agentName := "test-agent"

		// Call the function
		err := rp.handleAgentGet(connState, key, mockWriter, agentName, logEntry)

		// Assertions
		require.NoError(t, err)
		require.Equal(t, 1, mockSendFunc.callCount)
		require.True(t, mockWriter.writeToArgoCDRedisSocketCalled)
		expectedResponse := "-\r\n"
		require.Equal(t, expectedResponse, string(mockWriter.writtenBytes))
	})

	t.Run("error from get response should be returned within Get body", func(t *testing.T) {
		// Setup mocks
		mockWriter := &mockArgoCDRedisWriter{}
		mockSendFunc := &mockSendSynchronousMessageToAgentFunc{
			responseToReturn: &event.RedisResponseBody{
				Get: &event.RedisResponseBodyGet{
					Bytes:    nil,
					CacheHit: false,
					Error:    "redis connection failed",
				},
			},
		}

		// Create RedisProxy instance
		rp := &RedisProxy{
			sendSynchronousMessageToAgentFn: mockSendFunc.call,
		}

		// Setup connection state
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		connState := &connectionState{
			connectionCtx:      ctx,
			connectionCancelFn: cancel,
			connUUID:           uuid.New().String(),
			pingRoutineStarted: make(map[string]bool),
		}

		// Test data
		key := "app|managed-resources|test-agent_my-app|1.8.3"
		agentName := "test-agent"

		// Call the function
		err := rp.handleAgentGet(connState, key, mockWriter, agentName, logEntry)

		// Assertions
		require.Error(t, err)
		require.Contains(t, err.Error(), "unexpected error: redis connection failed")
		require.Equal(t, 1, mockSendFunc.callCount)
		require.False(t, mockWriter.writeToArgoCDRedisSocketCalled)
	})

}

func Test_handleAgentSubscribe(t *testing.T) {
	logEntry := log()

	t.Run("successful subscription", func(t *testing.T) {
		// Setup mocks
		mockWriter := &mockArgoCDRedisWriter{}
		mockSendFunc := &mockSendSynchronousMessageToAgentFunc{
			responseToReturn: &event.RedisResponseBody{
				SubscribeResponse: &event.RedisResponseBodySubscribeResponse{
					Error: "", // no error
				},
			},
		}

		// Create RedisProxy instance with nil tracker since we're ignoring channel logic
		rp := &RedisProxy{
			sendSynchronousMessageToAgentFn: mockSendFunc.call,
			ConnectionIDTracker:             nil,
		}

		// Setup connection state
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		connState := &connectionState{
			connectionCtx:               ctx,
			connectionCancelFn:          cancel,
			connUUID:                    "test-connection-uuid",
			connectionUUIDEventsChannel: make(chan *cloudevents.Event, 1),
			pingRoutineStarted:          make(map[string]bool),
		}

		// Test data
		channelName := "app|managed-resources|test-agent_my-app|1.8.3"
		agentName := "test-agent"

		// Call the function
		err := rp.handleAgentSubscribe(connState, channelName, agentName, mockWriter, logEntry)

		// Assertions
		require.NoError(t, err)
		require.Equal(t, 1, mockSendFunc.callCount)
		require.Equal(t, agentName, mockSendFunc.lastAgentName)
		require.Equal(t, "test-connection-uuid", mockSendFunc.lastConnUUID)
		require.NotNil(t, mockSendFunc.lastBody.Subscribe)
		require.Equal(t, channelName, mockSendFunc.lastBody.Subscribe.ChannelName)

		// Check that the correct response was written
		require.True(t, mockWriter.writeToArgoCDRedisSocketCalled)
		expectedResponse := fmt.Sprintf(">3\r\n$9\r\nsubscribe\r\n$%d\r\n%s\r\n:1\r\n", len([]byte(channelName)), channelName)
		require.Equal(t, expectedResponse, string(mockWriter.writtenBytes))

		// Check that ping routine was started
		require.True(t, connState.pingRoutineStarted[agentName])
	})

}

// generateSelfSignedCert generates a self-signed TLS certificate for 127.0.0.1
// and returns a tls.Certificate and the parsed x509 certificate.
func generateSelfSignedCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	keypair := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}
	return keypair, cert
}

func Test_RedisProxy_Start_WithTLSListener(t *testing.T) {
	// Upstream dummy TCP listener
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer upstreamLn.Close()
	go func() {
		// Accept and close connections to satisfy proxy dial
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Self-signed server cert for proxy listener
	keypair, cert := generateSelfSignedCert(t)

	rp := New(RedisProxyConfig{
		ListenAddress:         "127.0.0.1:0",
		PrincipalRedisAddress: upstreamLn.Addr().String(),
		SendSynchronousMessageToAgentFunc: func(agentName string, connectionUUID string, body event.RedisCommandBody) *event.RedisResponseBody {
			return nil
		},
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{keypair}},
	})

	require.NoError(t, rp.Start())
	defer func() { _ = rp.Stop() }()

	// Build client config trusting the self-signed cert
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	clientTLS := &tls.Config{
		RootCAs:    pool,
		ServerName: "127.0.0.1",
	}

	// Connect to proxy listener using TLS
	addr := rp.listener.Addr().String()
	conn, err := tls.Dial("tcp", addr, clientTLS)
	require.NoError(t, err)
	_ = conn.Close()
}

func Test_establishConnectionToPrincipalRedis_WithTLS(t *testing.T) {
	// Start a TLS upstream server
	keypair, cert := generateSelfSignedCert(t)
	srvTLS := &tls.Config{Certificates: []tls.Certificate{keypair}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	require.NoError(t, err)
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Accept one connection, perform handshake, then close shortly after
		c, err := ln.Accept()
		if err == nil {
			if sc, ok := c.(*tls.Conn); ok {
				_ = sc.SetDeadline(time.Now().Add(2 * time.Second))
				_ = sc.Handshake()
			}
			_ = c.Close()
		}
	}()

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	upTLS := &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}

	rp := &RedisProxy{upstreamTLSConfig: upTLS}
	logEntry := log()
	conn, err := rp.establishConnectionToPrincipalRedis(ln.Addr().String(), logEntry)
	require.NoError(t, err)
	require.IsType(t, &tls.Conn{}, conn)
	_ = conn.Close()
	<-done

	// Also verify that without TLS config we get a non-TLS connection type
	rp2 := &RedisProxy{}
	plainConn, err := rp2.establishConnectionToPrincipalRedis(ln.Addr().String(), logEntry)
	require.NoError(t, err)
	require.NotNil(t, plainConn)
	_, isTLS := plainConn.(*tls.Conn)
	require.False(t, isTLS)
	_ = plainConn.Close()
}
