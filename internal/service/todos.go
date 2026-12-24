package service

import (
	"context"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/todos"
)

type todoStore struct{ a *App }

func (s todoStore) Spaces(context.Context) ([]string, error) { return s.a.Engine.ListUserShards() }
func (s todoStore) ListFragments(ctx context.Context, space string) ([]todos.FragmentRecord, error) {
	recs, err := s.a.DB.ListFragments(space)
	if err != nil {
		return nil, err
	}
	out := make([]todos.FragmentRecord, 0, len(recs))
	for _, r := range recs {
		if r.Forgotten || r.Level >= memengine.LockedNoteLevel {
			continue
		}
		text := ""
		if r.Level > 0 || len(r.Ciphertext) > 0 {
			plain, ok := s.a.Engine.OpenFragmentPlaintext(ctx, r, memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()})
			if !ok {
				continue
			}
			text = string(plain)
		} else {
			text = string(r.Data)
		}
		out = append(out, todos.FragmentRecord{Space: r.Shard, Seq: r.Seq, Class: r.Class, Text: text, Supersedes: r.Supersedes})
	}
	return out, nil
}
func (s todoStore) CommitTodo(ctx context.Context, space, text string, supersedes int64) (int64, error) {
	res, err := s.a.Remember(ctx, "owner", memengine.RememberInput{Shard: space, Class: todos.FragmentClass, Text: text, Level: memengine.DefaultPrivateNoteLevel, Supersedes: supersedes})
	if err != nil {
		return 0, err
	}
	return res.Seq, nil
}
func (a *App) ListTodos(ctx context.Context, includeDone bool) ([]todos.Item, error) {
	return todos.List(ctx, todoStore{a}, includeDone)
}
func (a *App) AddTodo(ctx context.Context, space, text string) (todos.Item, error) {
	return todos.Add(ctx, todoStore{a}, space, text)
}
func (a *App) CompleteTodo(ctx context.Context, space, id string) (todos.Item, error) {
	return todos.Complete(ctx, todoStore{a}, space, id)
}
