package audit

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/vladislavsolodki/haltwitness/internal/ingest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// AttemptHeader correlates HTTP requests with evidence for their individual audit attempt.
const AttemptHeader = "X-HaltWitness-Attempt"

// adapter provides the request call and transport cleanup for an individual audit attempt.
type adapter struct {
	call       func(context.Context, string) error
	close      func()
	disconnect func()
}

// network holds the endpoint and allowed address ranges enforced at dial time.
type network struct {
	address      string
	allowed      []netip.Prefix
	loopbackOnly bool
}

// dial resolves the authorized host and connects only to a validated address.
func (n network) dial(ctx context.Context, address string) (net.Conn, error) {
	if address != n.address {
		return nil, fmt.Errorf("unexpected dial destination")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial destination")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 || len(ips) > 16 {
		return nil, fmt.Errorf("unable to resolve authorized destination")
	}
	for _, ip := range ips {
		if !n.permitted(ip.Unmap()) {
			return nil, fmt.Errorf("resolved IP outside authorized scope")
		}
	}
	var dialer net.Dialer
	// Dial the validated address directly to avoid a second lookup after authorization.
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ips[0].Unmap().String(), port))
}

// permitted checks an address against authorized ranges and any required loopback restriction.
func (n network) permitted(ip netip.Addr) bool {
	if n.loopbackOnly && !ip.IsLoopback() {
		return false
	}
	for _, scope := range n.allowed {
		if scope.Contains(ip) {
			return true
		}
	}
	return false
}

// makeAdapter selects the transport after applying network and credential authorization.
func makeAdapter(c Config, a Authorization, endpoint *url.URL) (adapter, error) {
	scopes, err := prefixes(a.AllowedIPs)
	if err != nil {
		return adapter{}, err
	}
	secure := endpoint.Scheme == "https" || endpoint.Scheme == "grpcs"
	if !secure && !a.AllowInsecureLoopback {
		return adapter{}, fmt.Errorf("plaintext is permitted only with explicit loopback authorization")
	}
	token, err := bearer(a.BearerEnv)
	if err != nil {
		return adapter{}, err
	}
	netConfig := network{address: endpoint.Host, allowed: scopes, loopbackOnly: !secure}
	if endpoint.Scheme == "grpc" || endpoint.Scheme == "grpcs" {
		return grpcAdapter(c, a, endpoint, netConfig, token)
	}
	return httpAdapter(c, netConfig, token), nil
}

// bearer reads only the named credential and rejects values unsafe for request headers.
func bearer(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	value, ok := os.LookupEnv(name)
	if !ok || value == "" || len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("invalid authorized bearer credential")
	}
	return value, nil
}

// httpAdapter builds an HTTP client without redirects or connection reuse for the controlled audit.
func httpAdapter(c Config, n network, bearer string) adapter {
	var wire net.Conn
	var held = make(chan net.Conn, 1)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			conn, err := n.dial(ctx, address)
			if err == nil {
				select {
				case held <- conn:
				default:
				}
			}
			return conn, err
		},
		DisableKeepAlives: true, ResponseHeaderTimeout: 35 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	run := func(ctx context.Context, id string) error { return invokeHTTP(ctx, client, c.Target, bearer, id) }
	drop := func() {
		select {
		case wire = <-held:
			_ = wire.Close()
		default:
		}
	}
	return adapter{call: run, close: transport.CloseIdleConnections, disconnect: drop}
}

// invokeHTTP sends the authorized request and bounds the response body before classifying transport completion.
func invokeHTTP(ctx context.Context, client *http.Client, target Target, bearer, id string) error {
	req, err := http.NewRequestWithContext(ctx, target.Operation, target.URL, strings.NewReader(target.Body))
	if err != nil {
		return fmt.Errorf("invalid HTTP request")
	}
	req.Header.Set(AttemptHeader, id)
	if target.Body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("HTTP transport failed")
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return fmt.Errorf("HTTP redirect blocked")
	}
	count, err := io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20+1))
	if err != nil || count > 1<<20 {
		return fmt.Errorf("HTTP response read failed or exceeded limit")
	}
	return nil
}

// grpcAdapter configures a unary gRPC client with the authorized descriptor, destination, and TLS policy.
func grpcAdapter(c Config, a Authorization, u *url.URL, n network, bearer string) (adapter, error) {
	method, err := methodDescriptor(a, c.Target.Operation)
	if err != nil {
		return adapter{}, err
	}
	creds := insecure.NewCredentials()
	if u.Scheme == "grpcs" {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()})
	}
	conn, err := grpc.NewClient("passthrough:///"+u.Host,
		grpc.WithTransportCredentials(creds), grpc.WithContextDialer(n.dial), grpc.WithDisableRetry(), grpc.WithNoProxy(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(1<<20), grpc.MaxCallSendMsgSize(1<<20)))
	if err != nil {
		return adapter{}, fmt.Errorf("unable to initialize unary gRPC client")
	}
	run := func(ctx context.Context, id string) error {
		return invokeGRPC(ctx, conn, method, c.Target, bearer, id)
	}
	return adapter{call: run, close: func() { _ = conn.Close() }}, nil
}

// methodDescriptor checks the authorized descriptor digest and resolves a matching unary method.
func methodDescriptor(a Authorization, operation string) (protoreflect.MethodDescriptor, error) {
	file, err := os.Open(a.DescriptorFile)
	if err != nil {
		return nil, fmt.Errorf("unable to open authorized descriptor file")
	}
	defer file.Close()
	data, err := ingest.Read(file, 1<<20)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != a.DescriptorSHA256 {
		return nil, fmt.Errorf("descriptor contents do not match authorized digest")
	}
	set := new(descriptorpb.FileDescriptorSet)
	if err := proto.Unmarshal(data, set); err != nil {
		return nil, fmt.Errorf("invalid descriptor set")
	}
	files, err := protodesc.NewFiles(set)
	if err != nil {
		return nil, fmt.Errorf("unresolved or invalid descriptor set")
	}
	name := strings.ReplaceAll(strings.TrimPrefix(operation, "/"), "/", ".")
	descriptor, err := files.FindDescriptorByName(protoreflect.FullName(name))
	method, ok := descriptor.(protoreflect.MethodDescriptor)
	if err != nil || !ok || method.IsStreamingClient() || method.IsStreamingServer() {
		return nil, fmt.Errorf("authorized descriptor has no matching unary method")
	}
	return method, nil
}

// invokeGRPC uses dynamic messages to invoke the authorized unary method and attach attempt metadata.
func invokeGRPC(ctx context.Context, conn *grpc.ClientConn, method protoreflect.MethodDescriptor, target Target, bearer, id string) error {
	request := dynamicpb.NewMessage(method.Input())
	if strings.TrimSpace(target.Body) != "" {
		if err := protojson.Unmarshal([]byte(target.Body), request); err != nil {
			return fmt.Errorf("invalid unary gRPC request body")
		}
	}
	ctx = metadata.AppendToOutgoingContext(ctx, strings.ToLower(AttemptHeader), id)
	if bearer != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+bearer)
	}
	response := dynamicpb.NewMessage(method.Output())
	if err := conn.Invoke(ctx, target.Operation, request, response); err != nil {
		return grpcCallError(ctx, err)
	}
	return nil
}

var errUnaryGRPC = errors.New("unary gRPC call failed")

// grpcCallError maps matching local context signals while rejecting unrelated transport statuses.
func grpcCallError(ctx context.Context, err error) error {
	switch status.Code(err) {
	case codes.DeadlineExceeded:
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			// A remote deadline response can arrive before the already-due local timer signals.
			<-ctx.Done()
			return ctx.Err()
		}
	case codes.Canceled:
		if ctx.Err() == context.Canceled {
			return context.Canceled
		}
	}
	return errUnaryGRPC
}
