package sipua

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/sanntsu-corporation/sipclient-mcp/internal/apierr"
	"github.com/sanntsu-corporation/sipclient-mcp/internal/media/codec"
	"github.com/sanntsu-corporation/sipclient-mcp/internal/session"
)

// failOneFrame is an artifact store whose second audio-frame write fails, as on a
// momentarily full disk. Every other write, the header patch and Close succeed.
type failOneFrame struct{ session.ArtifactStore }

func (s failOneFrame) Create(ctx context.Context, callHandle, name string) (io.WriteCloser, error) {
	w, err := s.ArtifactStore.Create(ctx, callHandle, name)
	if err != nil {
		return nil, err
	}
	return &failOneFrameWriter{WriteCloser: w, WriterAt: w.(io.WriterAt)}, nil
}

type failOneFrameWriter struct {
	io.WriteCloser
	io.WriterAt
	writes int
}

func (w *failOneFrameWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == 3 {
		return 0, errors.New("write /private/path/recording.wav: no space left on device")
	}
	return w.WriteCloser.Write(p)
}

func TestRecordStopReportsAFailedFrameWrite(t *testing.T) {
	u, ml, store := recordHarness(t)
	u.cfg.Artifacts = failOneFrame{store}
	ctx := context.Background()
	if _, err := u.RecordStart(ctx, "d1", testCallHandle, ""); err != nil {
		t.Fatalf("RecordStart: %v", err)
	}
	for range 3 {
		_ = ml.recorder().Write(make([]int16, codec.SamplesPerFrame))
	}

	info, dur, err := u.RecordStop(ctx, "d1", testCallHandle, "")

	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.CodeInternal || !strings.Contains(ae.Message, "incomplete") {
		t.Fatalf("RecordStop err=%v want an internal error saying the recording is incomplete", err)
	}
	if ae.Detail["incomplete"] != true {
		t.Fatalf("detail=%v want incomplete: true", ae.Detail)
	}
	if strings.Contains(ae.Message, "/private/path") {
		t.Fatalf("message %q exposes the artifact's file path", ae.Message)
	}
	if info.Name != "recording.wav" || info.URI != ae.Detail["uri"] || dur != 40 {
		t.Fatalf("info=%+v duration=%d detail=%v want the partial recording (40 ms)", info, dur, ae.Detail)
	}
	if ml.currentOp() != opNone {
		t.Fatal("RecordStop did not release the play-or-record slot")
	}
}

func TestMediaPlanRecordStepReportsAFailedFrameWrite(t *testing.T) {
	u, ml, store := recordHarness(t)
	u.cfg.Artifacts = failOneFrame{store}
	events := &recordingEmit{}
	ml.emit = func(ev session.UAEvent) {
		if ev.Kind == session.UAEventRecordStart {
			for range 3 {
				_ = ml.recorder().Write(make([]int16, codec.SamplesPerFrame))
			}
		}
		events.emit(ev)
	}
	d, err := u.lookup("d1")
	if err != nil {
		t.Fatal(err)
	}
	d.callHandle = testCallHandle

	u.launchMediaPlan(d, ml, []session.MediaPlanStep{{Op: "record", DurationMs: 5}})
	waitFor(t, func() bool {
		v, ok := u.MediaPlanView("d1")
		return ok && v.State != "running"
	})

	if v, _ := u.MediaPlanView("d1"); v.State != "failed" {
		t.Fatalf("plan state=%q want failed", v.State)
	}
	for _, ev := range events.snapshot() {
		if ev.Kind == session.UAEventRecordStop {
			if ev.Detail["incomplete"] != true {
				t.Fatalf("record_stop detail=%v want incomplete=true", ev.Detail)
			}
			return
		}
	}
	t.Fatal("no record_stop event for the incomplete recording")
}
