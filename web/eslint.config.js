import globals from "globals";

export default [
  {
    files: ["src/**/*.{js,jsx}"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      parserOptions: { ecmaFeatures: { jsx: true } },
      globals: {
        ...globals.browser,
        ...globals.es2024,
      },
    },
    rules: {
      // The build catches syntax errors but not a reference to a missing
      // useState declaration. This is the check that prevents a white-screen
      // "setAllowStateChanging is not defined" deploy.
      "no-undef": "error",
    },
  },
];
