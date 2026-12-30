import { describe, it, expect, vi } from "vitest";
import { renderHook } from "@testing-library/react";
import { useCountUp } from "./useCountUp";

function mockReducedMotion(reduce: boolean) {
  window.matchMedia = vi.fn().mockImplementation((query: string) => ({
    matches: reduce,
    media: query,
    onchange: null,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
  }));
}

describe("useCountUp", () => {
  it("returns null until a target is provided", () => {
    const { result } = renderHook(() => useCountUp(null));
    expect(result.current).toBeNull();
  });

  it("settles instantly to the target under reduced motion", () => {
    mockReducedMotion(true);
    const { result } = renderHook(() => useCountUp(42));
    expect(result.current).toBe(42);
  });

  it("settles instantly when inactive (no animation)", () => {
    mockReducedMotion(false);
    const { result } = renderHook(() => useCountUp(7, false));
    expect(result.current).toBe(7);
  });
});
