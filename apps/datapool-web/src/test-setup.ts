import { afterEach } from "vitest";
import { cleanup, configure } from "@testing-library/react";

configure({ asyncUtilTimeout: 5000 }); // shared CI machines are slow

afterEach(() => {
  cleanup();
  sessionStorage.clear();
});
