// React 18 + HTM bindings (zero-build ES module setup)
const React = window.React;
const ReactDOM = window.ReactDOM;
const html = window.htm.bind(React.createElement);

export const {
  useState,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useCallback,
  createContext,
  useContext,
} = React;

export { React, ReactDOM, html };
