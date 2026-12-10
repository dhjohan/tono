// Negative fixture for the execution boundary guard: if any audit code ever
// imports or evaluates this file, the module scope throws and the test fails.
throw new Error('audit executed guest fixture bytes');

export const never = true;
