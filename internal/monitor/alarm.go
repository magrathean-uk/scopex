package monitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// The pause between attempts to deliver an alarm doubles from alarmRetry on.
	// A run that goes on tries again after its next check. One that ends has only
	// lastAttempts, which last about four minutes.
	alarmAttempts = 3
	lastAttempts  = 8
	alarmRetry    = 2 * time.Second
	// silentFor is the time without a complete check that is worth an alarm.
	silentFor = 30 * time.Minute
)

// Alarm reports that the log failed a check or that the monitor cannot go on.
type Alarm struct {
	Kind    string    `json:"kind"` // "alarm"
	Origin  string    `json:"origin"`
	Alarm   string    `json:"alarm"`
	Message string    `json:"message"`
	Time    time.Time `json:"time"`
	// VerifiedSize is the tree size of the last complete check.
	VerifiedSize int64 `json:"verified_size"`
}

// Heartbeat reports a complete check, whether or not there were events.
type Heartbeat struct {
	Kind           string    `json:"kind"` // "heartbeat"
	Origin         string    `json:"origin"`
	Time           time.Time `json:"time"`
	VerifiedSize   int64     `json:"verified_size"`
	CheckpointTime time.Time `json:"checkpoint_time"`
	// WitnessedSize is the largest size with a verified witness quorum.
	WitnessedSize int64 `json:"witnessed_size,omitzero"`
}

func alarmName(err error) string {
	for _, known := range []struct {
		err  error
		name string
	}{
		{ErrInconsistent, "inconsistent_log"},
		{ErrWithheld, "evidence_withheld"},
		{ErrUnwitnessed, "witness_quorum_missing"},
		{ErrUnavailable, "log_unavailable"},
		{ErrCheck, "check_failed"},
	} {
		if errors.Is(err, known.err) {
			return known.name
		}
	}
	return "monitor_stopped"
}

// raise queues an alarm for deliver, once until its cause is settled. It reports
// whether the alarm is new.
func (m *Monitor) raise(cause error) bool {
	name := alarmName(cause)
	if m.raised[name] {
		return false
	}
	m.raised[name] = true
	waiting := slices.ContainsFunc(m.undelivered, func(alarm Alarm) bool { return alarm.Alarm == name })
	if m.config.Alarm == nil || waiting {
		return true
	}
	alarm := Alarm{Kind: "alarm", Origin: m.config.Origin, Alarm: name, Message: cause.Error(), Time: m.now().UTC()}
	if m.lastPass != nil {
		alarm.VerifiedSize = m.lastPass.Size
	}
	m.undelivered = append(m.undelivered, alarm)
	m.attempted = time.Time{}
	return true
}

// settle allows a new alarm for a cause that is over.
func (m *Monitor) settle(cause error) { delete(m.raised, alarmName(cause)) }

// deliver sends the waiting alarms, the oldest first. What cannot be delivered
// keeps waiting. Status output and the exit status report the cause as well.
func (m *Monitor) deliver(ctx context.Context, attempts int) {
	delay := alarmRetry
	for len(m.undelivered) != 0 && ctx.Err() == nil {
		alarm := m.undelivered[0]
		m.attempted = m.now()
		err := m.config.Alarm(ctx, alarm)
		if err == nil {
			m.undelivered = m.undelivered[1:]
			continue
		}
		m.notify("the alarm %s could not be delivered yet: %v", alarm.Alarm, err)
		if attempts--; attempts <= 0 || m.wait(ctx, delay) != nil {
			return
		}
		delay *= 2
	}
}

// watch runs within a check, because a server can make one check last for days.
// It raises the alarm for a check that does not end and delivers what waits.
func (m *Monitor) watch(ctx context.Context) {
	if trying := m.now().Sub(m.since); !m.since.IsZero() && trying >= silentFor {
		err := fmt.Errorf("%w: no check was completed in %s; %s; %s", ErrUnavailable, trying.Round(time.Second), m.position(), m.lastCheck())
		if m.raise(err) {
			m.notify("%v", err)
		}
	}
	if m.now().Sub(m.attempted) >= progressEvery {
		m.deliver(ctx, 1)
	}
}

func (m *Monitor) beat(ctx context.Context) error {
	now := m.now().UTC()
	if m.config.Heartbeat == nil || (!m.lastBeat.IsZero() && now.Sub(m.lastBeat) < m.config.HeartbeatEvery) {
		return nil
	}
	err := m.config.Heartbeat(ctx, Heartbeat{"heartbeat", m.config.Origin, now, m.head.Size, m.head.Time, m.witnessedSize})
	if err == nil {
		m.lastBeat = now
	}
	return err
}

// silent reports whether the last complete check is long ago.
func (m *Monitor) silent() bool {
	last := m.started
	if m.lastPass != nil {
		last = m.lastPass.At
	}
	return m.now().Sub(last) >= silentFor
}

func (m *Monitor) lastCheck() string {
	if m.lastPass == nil {
		return "no complete check so far"
	}
	return fmt.Sprintf("last complete check: size %d at %s", m.lastPass.Size, m.lastPass.At.Format(time.RFC3339))
}

// Once makes one complete check, including the wait for witness cosignatures.
func (m *Monitor) Once(ctx context.Context) error {
	err := m.Poll(ctx)
	if err == nil {
		err = m.awaitWitnesses(ctx)
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, ErrDelivery) && (!m.temporary(err) || m.silent()) {
		m.raise(err)
	}
	m.deliver(ctx, lastAttempts)
	if err != nil {
		return err
	}
	return m.beat(ctx)
}

// temporary reports whether a failed check can be an ordinary outage. A proxy in
// front of a server that restarts can answer with any status or content. Before
// the first accepted checkpoint, it more likely means a wrong address or key.
func (m *Monitor) temporary(err error) bool {
	return errors.Is(err, ErrUnavailable) || (errors.Is(err, ErrCheck) && m.state.Checkpoint != "")
}

// Follow polls until cancellation or a permanent verification or delivery error.
// A missing witness quorum is reported once and does not end it, so that a
// witness that is down cannot stop the events.
func (m *Monitor) Follow(ctx context.Context, interval time.Duration, report func(error)) error {
	if interval <= 0 {
		return errors.New("monitor poll interval must be positive")
	}
	if report == nil {
		report = func(error) {}
	}
	for {
		err := m.Poll(ctx)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err == nil:
			if err := m.overdue(); err != nil && m.raise(err) {
				report(err)
			}
		case errors.Is(err, ErrDelivery):
			report(err)
		case m.temporary(err):
			report(err)
			if m.silent() {
				m.raise(err)
			}
		default:
			m.raise(err)
			m.deliver(ctx, lastAttempts)
			return err
		}
		m.deliver(ctx, alarmAttempts)
		if err == nil {
			if err := m.beat(ctx); err != nil && ctx.Err() == nil {
				report(err)
			}
		}
		if err := m.wait(ctx, interval); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
