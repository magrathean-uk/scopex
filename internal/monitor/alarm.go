package monitor

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	alarmAttempts = 3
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

// raise sends the alarm to the configured receiver. Status output and the exit
// status report the error as well, so a failed delivery does not hide it.
func (m *Monitor) raise(ctx context.Context, cause error) {
	if m.config.Alarm == nil {
		return
	}
	alarm := Alarm{Kind: "alarm", Origin: m.config.Origin, Alarm: alarmName(cause), Message: cause.Error(), Time: m.now().UTC()}
	if m.lastPass != nil {
		alarm.VerifiedSize = m.lastPass.Size
	}
	for attempt := 1; ; attempt++ {
		err := m.config.Alarm(ctx, alarm)
		if err == nil {
			return
		}
		if attempt == alarmAttempts || m.wait(ctx, alarmRetry) != nil {
			m.notify("the alarm could not be delivered: %v", err)
			return
		}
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
	if err == nil {
		return m.beat(ctx)
	}
	if ctx.Err() == nil && !errors.Is(err, ErrDelivery) && (!errors.Is(err, ErrUnavailable) || m.silent()) {
		m.raise(ctx, err)
	}
	return err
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
	unavailable := false
	for {
		err := m.Poll(ctx)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err == nil:
			unavailable = false
			if err := m.overdue(); err != nil && !m.witnessAlarm {
				m.witnessAlarm = true
				report(err)
				m.raise(ctx, err)
			}
			if err := m.beat(ctx); err != nil && ctx.Err() == nil {
				report(err)
			}
		case errors.Is(err, ErrDelivery):
			report(err)
		case errors.Is(err, ErrUnavailable):
			report(err)
			if !unavailable && m.silent() {
				unavailable = true
				m.raise(ctx, err)
			}
		default:
			m.raise(ctx, err)
			return err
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
