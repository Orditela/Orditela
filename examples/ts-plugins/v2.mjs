export const api = 1;

export function prepare({ channel, payload }) {
  return { model: `offline-${channel}`, text: payload.trim() };
}
