package pool

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// ROOM-04. Questions are private: a non-admin sees only questions it asked, and
// only APPROVED answers to them. Admins see every question and every answer.

type Answer struct {
	ID         string    `json:"id"`
	QuestionID string    `json:"question_id"`
	Body       string    `json:"body"`
	Approved   bool      `json:"approved"`
	CreatedAt  time.Time `json:"created_at"`
}

type Question struct {
	ID        string    `json:"id"`
	RoomID    string    `json:"room_id"`
	AssetID   *string   `json:"asset_id"`
	Body      string    `json:"body"`
	Mine      bool      `json:"mine"`
	CreatedAt time.Time `json:"created_at"`
	Answers   []Answer  `json:"answers"`
}

func (s *Service) askQuestion(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Body    string  `json:"body"`
		AssetID *string `json:"asset_id"`
	}
	if err := decode(r, &in); err != nil || len(in.Body) < 1 || len(in.Body) > 4000 || (in.AssetID != nil && !validUUID(*in.AssetID)) {
		return errInvalid
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	if in.AssetID != nil { // per-document question: the document must be in the published room
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pool.room_items i WHERE i.room_id = $1 AND i.asset_id = $2
			AND i.removed_at IS NULL AND i.room_version_id = (SELECT v.id FROM pool.room_versions v
			  WHERE v.room_id = $1 AND v.published_at IS NOT NULL ORDER BY v.seq DESC LIMIT 1))`, room, *in.AssetID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return errNotFound
		}
	}
	q := Question{RoomID: room, AssetID: in.AssetID, Body: in.Body, Mine: true, Answers: []Answer{}}
	if err := tx.QueryRow(ctx, `INSERT INTO pool.questions(tenant_id, room_id, asset_id, asked_by, body)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3, $4) RETURNING id::text, created_at`,
		room, in.AssetID, a.MembershipID, in.Body).Scan(&q.ID, &q.CreatedAt); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "question.create", "room", room); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, q)
	return nil
}

func (s *Service) listQuestions(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT q.id::text, q.room_id::text, q.asset_id::text, q.body, q.asked_by = $2, q.created_at
		FROM pool.questions q WHERE q.room_id = $1 AND ($3::bool OR q.asked_by = $2)
		ORDER BY q.created_at, q.id LIMIT 500`, room, a.MembershipID, a.IsAdmin())
	if err != nil {
		return err
	}
	qs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Question, error) {
		q := Question{Answers: []Answer{}}
		return q, row.Scan(&q.ID, &q.RoomID, &q.AssetID, &q.Body, &q.Mine, &q.CreatedAt)
	})
	if err != nil {
		return err
	}
	for i := range qs {
		rows, err := tx.Query(ctx, `SELECT id::text, question_id::text, body, approved_at IS NOT NULL, created_at
			FROM pool.answers WHERE question_id = $1 AND ($2::bool OR approved_at IS NOT NULL) ORDER BY created_at, id`,
			qs[i].ID, a.IsAdmin())
		if err != nil {
			return err
		}
		if qs[i].Answers, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Answer]); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": qs})
	return nil
}

func (s *Service) answerQuestion(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	qid, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Body string `json:"body"`
	}
	if err := decode(r, &in); err != nil || len(in.Body) < 1 || len(in.Body) > 8000 {
		return errInvalid
	}
	ans := Answer{QuestionID: qid, Body: in.Body}
	var room string
	if err := tx.QueryRow(ctx, `INSERT INTO pool.answers(tenant_id, question_id, author_id, body)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3)
		RETURNING id::text, created_at, (SELECT q.room_id::text FROM pool.questions q WHERE q.id = $1)`,
		qid, a.MembershipID, in.Body).Scan(&ans.ID, &ans.CreatedAt, &room); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "answer.create", "room", room); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, ans)
	return nil
}

func (s *Service) approveAnswer(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	ans := Answer{Approved: true}
	var room string
	err = tx.QueryRow(ctx, `UPDATE pool.answers x SET approved_by = $2, approved_at = now()
		FROM pool.questions q WHERE x.id = $1 AND x.approved_at IS NULL AND q.tenant_id = x.tenant_id AND q.id = x.question_id
		RETURNING x.id::text, x.question_id::text, x.body, x.created_at, q.room_id::text`, id, a.MembershipID).
		Scan(&ans.ID, &ans.QuestionID, &ans.Body, &ans.CreatedAt, &room)
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "answer.approve", "room", room); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, ans)
	return nil
}
