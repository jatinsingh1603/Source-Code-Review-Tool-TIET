export interface Sizes {
  largestScriptKb: number;
  largestScript: string;
  totalScriptKb: number;
  totalStyleKb: number;
}
export declare const BUDGETS: { largestScriptKb: number; totalScriptKb: number; totalStyleKb: number };
export declare function measure(dir: string): Sizes;
export declare function overBudget(sizes: Sizes, budgets?: typeof BUDGETS): string[];
