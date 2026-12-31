// Taken from https://github.com/chinzhiweiblank/coredns-acme/blob/e0cdfbdd78adfcc6c2d098255902f64ec60daecb/provider.go
// Copyright @chinzhiweiblank under Apache License 2.0
package acme

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/libdns/libdns"
)

type RecordStore struct {
	entries []libdns.Record
}

type Provider struct {
	sync.Mutex
	recordMap map[string]*RecordStore
}

func NewProvider() *Provider {
	return &Provider{Mutex: sync.Mutex{}, recordMap: make(map[string]*RecordStore)}
}

func (p *Provider) getZoneRecords(_ context.Context, zoneName string) *RecordStore {
	return p.recordMap[zoneName]
}

func compareRecords(a, b libdns.Record) bool {
	rrA := a.RR()
	rrB := b.RR()
	return rrA.Type == rrB.Type && rrA.Name == rrB.Name && rrA.Data == rrB.Data && rrA.TTL == rrB.TTL
}

func (r *RecordStore) deleteRecords(recs []libdns.Record) []libdns.Record {
	var deletedRecords []libdns.Record
	r.entries = slices.DeleteFunc(r.entries, func(entry libdns.Record) bool {
		for _, record := range recs {
			if compareRecords(entry, record) {
				deletedRecords = append(deletedRecords, record)
				return true
			}
		}
		return false
	})
	return deletedRecords
}

func (p *Provider) AppendRecords(ctx context.Context, zoneName string, recs []libdns.Record) ([]libdns.Record, error) {
	p.Lock()
	defer p.Unlock()
	zoneRecordStore := p.getZoneRecords(ctx, zoneName)
	if zoneRecordStore == nil {
		zoneRecordStore = new(RecordStore)
		p.recordMap[zoneName] = zoneRecordStore
	}

	// ACME DNS challenge need only one record, old record should be deleted
	if strings.HasPrefix(strings.ToLower(zoneName), DNSChallengeString) {
		zoneRecordStore.entries = recs
	} else {
		zoneRecordStore.entries = append(zoneRecordStore.entries, recs...)
	}

	return zoneRecordStore.entries, nil
}

func (p *Provider) DeleteRecords(ctx context.Context, zoneName string, recs []libdns.Record) ([]libdns.Record, error) {
	p.Lock()
	defer p.Unlock()
	zoneRecordStore := p.getZoneRecords(ctx, zoneName)
	if zoneRecordStore == nil {
		return nil, nil
	}
	deletedRecords := zoneRecordStore.deleteRecords(recs)
	return deletedRecords, nil
}

func (p *Provider) GetRecords(ctx context.Context, zoneName string) ([]libdns.Record, error) {
	p.Lock()
	defer p.Unlock()
	records := p.getZoneRecords(ctx, zoneName)
	if records == nil {
		return nil, fmt.Errorf("no records were found for %v", zoneName)
	}
	return records.entries, nil
}

var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)

const (
	DNSChallengeString   = "_acme-challenge."
	CertificateAuthority = "letsencrypt.org."
)
