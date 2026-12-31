package plugin

import (
	"context"
	"strings"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
)

func TestQueryData(t *testing.T) {
	ds := Datasource{}

	resp, err := ds.QueryData(
		context.Background(),
		&backend.QueryDataRequest{
			Queries: []backend.DataQuery{
				{RefID: "A"},
			},
		},
	)
	if err != nil {
		t.Error(err)
	}

	if len(resp.Responses) != 1 {
		t.Fatal("QueryData must return a response")
	}
}

// The health check tells the user that OSV can't be reached, and nothing
// about the network: no address, no dial error.
func TestCheckHealthHidesTheNetworkError(t *testing.T) {
	inst, err := NewDatasource(context.Background(), backend.DataSourceInstanceSettings{})
	if err != nil {
		t.Fatal(err)
	}
	ds := inst.(*Datasource)
	ds.baseURL = "http://127.0.0.1:1" // nothing listens here

	res, err := ds.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != backend.HealthStatusError {
		t.Fatalf("status = %v, want an error", res.Status)
	}
	for _, leak := range []string{"127.0.0.1", "dial", "connection refused", "http://"} {
		if strings.Contains(res.Message, leak) {
			t.Errorf("message %q contains %q", res.Message, leak)
		}
	}
}
