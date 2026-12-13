package core

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type queryRecordingDriver struct{}
type queryRecordingConnection struct{}
type queryRecordingRows struct{ done bool }

var recordedSQL struct {
	sync.Mutex
	query string
	args  []driver.NamedValue
}

func (queryRecordingDriver) Open(string) (driver.Conn, error) { return queryRecordingConnection{}, nil }
func (queryRecordingConnection) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}
func (queryRecordingConnection) Close() error { return nil }
func (queryRecordingConnection) Begin() (driver.Tx, error) {
	return nil, errors.New("unexpected transaction")
}
func (queryRecordingConnection) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	recordedSQL.Lock()
	defer recordedSQL.Unlock()
	recordedSQL.query = query
	recordedSQL.args = append([]driver.NamedValue(nil), args...)
	return &queryRecordingRows{}, nil
}
func (*queryRecordingRows) Columns() []string {
	return []string{"id", "username", "password", "passwordShow", "quota", "download", "upload", "useDays", "expiryDate"}
}
func (*queryRecordingRows) Close() error { return nil }
func (r *queryRecordingRows) Next(values []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(values, []driver.Value{int64(1), "fixture", strings.Repeat("a", 56), "RklYVFVSRQ==", int64(-1), int64(0), int64(0), int64(0), ""})
	return nil
}
func init() { sql.Register("trojan-query-recording", queryRecordingDriver{}) }
func TestUserLookupKeepsUntrustedValuesOutOfSQL(t *testing.T) {
	db, err := sql.Open("trojan-query-recording", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, input := range []string{"O'Reilly", "用户", "fixture' -- comment", "fake UNION SELECT constant"} {
		for _, lookup := range []func(*sql.DB, string) (*User, error){queryUserByName, queryUserByPass} {
			user, err := lookup(db, input)
			if err != nil || user == nil {
				t.Fatalf("lookup failed: %v", err)
			}
			recordedSQL.Lock()
			query := recordedSQL.query
			args := append([]driver.NamedValue(nil), recordedSQL.args...)
			recordedSQL.Unlock()
			if strings.Contains(query, input) || !strings.Contains(query, "BINARY") || strings.Count(query, "?") != 1 {
				t.Fatalf("unsafe query shape: %s", query)
			}
			if len(args) != 1 || !reflect.DeepEqual(args[0].Value, input) {
				t.Fatal("input was not passed as a bound parameter")
			}
		}
	}
}
