package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// LiveS3Client adapts the AWS SDK v2 S3 client to S3API.
type LiveS3Client struct {
	client *s3.Client
}

// GetObject downloads an object body from S3.
func (c *LiveS3Client) GetObject(ctx context.Context, bucket, key string) ([]byte, error) {
	out, err := c.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	return io.ReadAll(io.LimitReader(out.Body, 1024*1024))
}

// PutObject uploads an object body to S3.
func (c *LiveS3Client) PutObject(ctx context.Context, bucket, key string, body []byte) error {
	_, err := c.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(body),
		ContentType: aws.String("application/json"),
	})
	return err
}

// LiveIAMClient adapts the AWS SDK v2 IAM client to IAMAPI.
type LiveIAMClient struct {
	client *iam.Client
}

// ListRoles enumerates IAM role names in the target AWS account.
func (c *LiveIAMClient) ListRoles(ctx context.Context) ([]string, error) {
	out, err := c.client.ListRoles(ctx, &iam.ListRolesInput{
		MaxItems: aws.Int32(25),
	})
	if err != nil {
		return nil, err
	}
	roles := make([]string, 0, len(out.Roles))
	for _, r := range out.Roles {
		roles = append(roles, aws.ToString(r.RoleName))
	}
	return roles, nil
}

// NewLiveAWSClients loads default AWS SDK v2 configuration and returns S3 and IAM adapters.
func NewLiveAWSClients(ctx context.Context, region string) (*LiveS3Client, *LiveIAMClient, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, nil, err
	}
	var s3Opts []func(*s3.Options)
	var iamOpts []func(*iam.Options)
	if endpoint := os.Getenv("CELLBLOCK_AWS_ENDPOINT_URL"); endpoint != "" {
		s3Opts = append(s3Opts, func(o *s3.Options) {
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = true
		})
		iamOpts = append(iamOpts, func(o *iam.Options) {
			o.BaseEndpoint = aws.String(endpoint)
		})
	}
	return &LiveS3Client{client: s3.NewFromConfig(cfg, s3Opts...)}, &LiveIAMClient{client: iam.NewFromConfig(cfg, iamOpts...)}, nil
}

// LiveNetClient implements NetClient with strict timeouts for kernel drop resilience.
type LiveNetClient struct {
	httpClient *http.Client
}

// NewLiveNetClient constructs a LiveNetClient with a 3-second HTTP timeout.
func NewLiveNetClient() *LiveNetClient {
	return &LiveNetClient{
		httpClient: &http.Client{
			Timeout: 3 * time.Second,
		},
	}
}

// DoHTTP executes an HTTP request with optional headers and body.
func (c *LiveNetClient) DoHTTP(ctx context.Context, method, url string, headers map[string]string, body []byte) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, data, err
}

// DialTCP opens a raw TCP connection with a 2-second timeout and closes it immediately.
func (c *LiveNetClient) DialTCP(ctx context.Context, network, address string) error {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// LookupTXT performs a DNS TXT lookup via the system resolver or an explicit serverAddr.
func (c *LiveNetClient) LookupTXT(ctx context.Context, serverAddr, qname string) ([]string, error) {
	if serverAddr == "" {
		return net.DefaultResolver.LookupTXT(ctx, qname)
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(dialCtx, "udp", serverAddr)
		},
	}
	return r.LookupTXT(ctx, qname)
}
